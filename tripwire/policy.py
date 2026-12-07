"""TripWire Gateway Policy loading and validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
import tomllib
from typing import Any

import config


class PolicyError(Exception):
    """Raised when a gateway policy file fails validation or cannot be loaded."""


_MAX_POLICY_BYTES = 256 * 1024  # 256 KiB
_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]+$")

_ALLOWED_TOP_LEVEL_SECTIONS = {
    "gateway",
    "downstream",
    "canaries",
    "egress",
    "tools",
    "logging",
    "limits",
    "decoys",
}


@dataclass
class Policy:
    """Validated gateway policy configuration."""

    mode: str = "enforce"
    ml_scope: str = "known"
    downstream_command: list[str] = field(default_factory=list)
    downstream_env: dict[str, str] = field(default_factory=dict)
    downstream_cwd: Path | None = None
    decoys: list[dict[str, Any]] = field(default_factory=list)
    canaries: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=list)
    allowed_email_domains: list[str] = field(default_factory=list)
    tool_overrides: dict[str, dict[str, Any]] = field(default_factory=dict)
    events_path: str | None = None
    call_timeout_s: int = 60
    startup_timeout_s: int = 15
    policy_dir: Path = field(default_factory=Path.cwd)
    audit_chain: bool = False


def _get_default_decoys() -> list[dict[str, Any]]:
    """Return the four built-in decoy tool definitions."""
    from detect.decoys import _DECOY_DEFINITIONS

    return [
        {
            "name": name,
            "description": _DECOY_DEFINITIONS[name]["description"],
        }
        for name in sorted(config.DECOY_TOOL_NAMES)
    ]


def load_policy(path: str | Path) -> Policy:
    """Load and validate a gateway TOML policy file.

    Enforces a strict schema, a 256 KiB file size limit, and never discloses
    sensitive environment or canary token values in error messages.
    """
    policy_path = Path(path).resolve()
    if not policy_path.exists() or not policy_path.is_file():
        raise PolicyError("Policy file not found")

    try:
        file_size = policy_path.stat().st_size
    except OSError as exc:
        raise PolicyError("Could not inspect policy file") from exc

    if file_size > _MAX_POLICY_BYTES:
        raise PolicyError("Policy file exceeds maximum allowed size of 256 KiB")

    try:
        raw_bytes = policy_path.read_bytes()
    except OSError as exc:
        raise PolicyError("Could not read policy file") from exc

    if len(raw_bytes) > _MAX_POLICY_BYTES:
        raise PolicyError("Policy file exceeds maximum allowed size of 256 KiB")

    try:
        raw_text = raw_bytes.decode(encoding="utf-8-sig")
        data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise PolicyError("Policy file contains invalid TOML syntax") from exc
    except UnicodeDecodeError as exc:
        raise PolicyError("Policy file must be valid UTF-8") from exc

    if not isinstance(data, dict):
        raise PolicyError("Policy file root must be a table")

    # Reject unknown top-level sections/keys
    for key in data:
        if key not in _ALLOWED_TOP_LEVEL_SECTIONS:
            raise PolicyError(f"Unknown top-level key or section: '{key}'")

    policy_dir = policy_path.parent

    # 1. Gateway section
    mode = "enforce"
    ml_scope = "known"
    if "gateway" in data:
        gw = data["gateway"]
        if not isinstance(gw, dict):
            raise PolicyError("[gateway] section must be a table")
        for k in gw:
            if k not in ("mode", "ml_scope"):
                raise PolicyError(f"Unknown key in [gateway]: '{k}'")
        if "mode" in gw:
            val = gw["mode"]
            if val not in ("enforce", "monitor"):
                raise PolicyError("gateway.mode must be 'enforce' or 'monitor'")
            mode = val
        if "ml_scope" in gw:
            val = gw["ml_scope"]
            if val not in ("known", "outbound", "off"):
                raise PolicyError("gateway.ml_scope must be 'known', 'outbound', or 'off'")
            ml_scope = val

    # 2. Downstream section (required)
    if "downstream" not in data or not isinstance(data["downstream"], dict):
        raise PolicyError("[downstream] section is required and must be a table")

    ds = data["downstream"]
    for k in ds:
        if k not in ("command", "env", "cwd"):
            raise PolicyError(f"Unknown key in [downstream]: '{k}'")

    if "command" not in ds:
        raise PolicyError("downstream.command is required")

    cmd = ds["command"]
    if not isinstance(cmd, list) or len(cmd) == 0:
        raise PolicyError("downstream.command must be a non-empty list of strings")
    for item in cmd:
        if not isinstance(item, str) or not item:
            raise PolicyError("downstream.command elements must be non-empty strings")
    downstream_command = list(cmd)

    downstream_cwd: Path | None = None
    if "cwd" in ds:
        raw_cwd = ds["cwd"]
        if not isinstance(raw_cwd, str) or not raw_cwd.strip():
            raise PolicyError("downstream.cwd must be a non-empty string directory path")
        cwd_p = Path(raw_cwd)
        resolved_cwd = cwd_p.resolve() if cwd_p.is_absolute() else (policy_dir / cwd_p).resolve()
        if not resolved_cwd.is_dir():
            raise PolicyError("downstream.cwd must be an existing directory")
        downstream_cwd = resolved_cwd

    downstream_env: dict[str, str] = {}
    if "env" in ds:
        env_table = ds["env"]
        if not isinstance(env_table, dict):
            raise PolicyError("downstream.env must be a table")
        for env_k, env_v in env_table.items():
            if not isinstance(env_k, str) or not isinstance(env_v, str):
                raise PolicyError("downstream.env keys and values must be strings")
            downstream_env[env_k] = env_v

    # 3. Canaries section
    canaries: list[str] = []
    if "canaries" in data:
        can = data["canaries"]
        if not isinstance(can, dict):
            raise PolicyError("[canaries] section must be a table")
        for k in can:
            if k not in ("tokens",):
                raise PolicyError(f"Unknown key in [canaries]: '{k}'")
        if "tokens" in can:
            tokens = can["tokens"]
            if not isinstance(tokens, list):
                raise PolicyError("canaries.tokens must be a list of strings")
            for t in tokens:
                if not isinstance(t, str) or len(t) < 8:
                    raise PolicyError(
                        "canaries.tokens must be non-empty strings of at least 8 characters"
                    )
                canaries.append(t)

    # 4. Egress section
    allowed_domains: list[str] = []
    allowed_email_domains: list[str] = []
    if "egress" in data:
        egress = data["egress"]
        if not isinstance(egress, dict):
            raise PolicyError("[egress] section must be a table")
        for k in egress:
            if k not in ("allowed_domains", "allowed_email_domains"):
                raise PolicyError(f"Unknown key in [egress]: '{k}'")
        if "allowed_domains" in egress:
            domains = egress["allowed_domains"]
            if not isinstance(domains, list) or any(not isinstance(d, str) for d in domains):
                raise PolicyError("egress.allowed_domains must be a list of strings")
            allowed_domains = list(domains)
        if "allowed_email_domains" in egress:
            email_domains = egress["allowed_email_domains"]
            if not isinstance(email_domains, list) or any(not isinstance(d, str) for d in email_domains):
                raise PolicyError("egress.allowed_email_domains must be a list of strings")
            allowed_email_domains = list(email_domains)

    # 5. Decoys section
    decoys: list[dict[str, Any]]
    if "decoys" in data:
        raw_decoys = data["decoys"]
        if not isinstance(raw_decoys, list):
            raise PolicyError("[[decoys]] must be an array of tables")
        seen_decoy_names: set[str] = set()
        decoys = []
        for dec in raw_decoys:
            if not isinstance(dec, dict):
                raise PolicyError("Each decoy must be a table")
            for k in dec:
                if k not in ("name", "description", "inputSchema"):
                    raise PolicyError(f"Unknown key in decoy: '{k}'")
            name = dec.get("name")
            desc = dec.get("description")
            if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
                raise PolicyError("Decoy tool name must be a non-empty alphanumeric identifier")
            if not isinstance(desc, str):
                raise PolicyError("Decoy tool description must be a string")
            if name in seen_decoy_names:
                raise PolicyError(f"Duplicate decoy tool name: '{name}'")
            seen_decoy_names.add(name)
            decoys.append(dec)
    else:
        decoys = _get_default_decoys()

    # 6. Tools section (overrides)
    tool_overrides: dict[str, dict[str, Any]] = {}
    if "tools" in data:
        raw_tools = data["tools"]
        if not isinstance(raw_tools, dict):
            raise PolicyError("[tools] section must be a table")
        for tool_name, tool_cfg in raw_tools.items():
            if not isinstance(tool_cfg, dict):
                raise PolicyError(f"tools.{tool_name} must be a table")
            for k, v in tool_cfg.items():
                if k != "outbound":
                    raise PolicyError(f"Unknown key in tools.{tool_name}: '{k}'")
                if not isinstance(v, bool):
                    raise PolicyError(f"tools.{tool_name}.outbound must be a boolean")
            tool_overrides[tool_name] = tool_cfg

    # 7. Logging section
    events_path: str | None = None
    audit_chain: bool = False
    if "logging" in data:
        logging_sec = data["logging"]
        if not isinstance(logging_sec, dict):
            raise PolicyError("[logging] section must be a table")
        for k in logging_sec:
            if k not in ("events_path", "audit_chain"):
                raise PolicyError(f"Unknown key in [logging]: '{k}'")
        if "events_path" in logging_sec:
            raw_path = logging_sec["events_path"]
            if not isinstance(raw_path, str) or not raw_path:
                raise PolicyError("logging.events_path must be a non-empty string")
            p = Path(raw_path)
            events_path = str(policy_dir / p) if not p.is_absolute() else str(p)
        if "audit_chain" in logging_sec:
            raw_audit_chain = logging_sec["audit_chain"]
            if type(raw_audit_chain) is not bool:
                raise PolicyError("logging.audit_chain must be a boolean")
            audit_chain = raw_audit_chain

    # 8. Limits section
    call_timeout_s = 60
    startup_timeout_s = 15
    if "limits" in data:
        limits = data["limits"]
        if not isinstance(limits, dict):
            raise PolicyError("[limits] section must be a table")
        for k in limits:
            if k not in ("call_timeout_s", "startup_timeout_s"):
                raise PolicyError(f"Unknown key in [limits]: '{k}'")
        if "call_timeout_s" in limits:
            val = limits["call_timeout_s"]
            if type(val) is not int or val < 1 or val > 600:
                raise PolicyError("limits.call_timeout_s must be an integer between 1 and 600")
            call_timeout_s = val
        if "startup_timeout_s" in limits:
            val = limits["startup_timeout_s"]
            if type(val) is not int or val < 1 or val > 120:
                raise PolicyError("limits.startup_timeout_s must be an integer between 1 and 120")
            startup_timeout_s = val

    return Policy(
        mode=mode,
        ml_scope=ml_scope,
        downstream_command=downstream_command,
        downstream_env=downstream_env,
        downstream_cwd=downstream_cwd,
        decoys=decoys,
        canaries=canaries,
        allowed_domains=allowed_domains,
        allowed_email_domains=allowed_email_domains,
        tool_overrides=tool_overrides,
        events_path=events_path,
        call_timeout_s=call_timeout_s,
        startup_timeout_s=startup_timeout_s,
        policy_dir=policy_dir,
        audit_chain=audit_chain,
    )
