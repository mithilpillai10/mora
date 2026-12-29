"""TripWire Gateway Policy loading and validation."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat
import tomllib
from typing import TYPE_CHECKING, Any

import config

if TYPE_CHECKING:
    from tripwire.behavior_policy import BehaviorPolicy, CompiledBehaviorPolicy, DriftReport, ValidationResult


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
    "delegation",
    "skills",
    "tasks",
}


@dataclass
class SkillsPolicy:
    """Validated [skills] policy configuration for io.modelcontextprotocol/skills (SEP-2640)."""

    enabled: bool = True
    allow_dynamic: bool = False
    max_skill_bytes: int = 262_144
    max_manifest_skills: int = 256
    max_catalog_ttl_s: float = 300.0


@dataclass
class TasksPolicy:
    """Validated [tasks] policy configuration for io.modelcontextprotocol/tasks (SEP-2663)."""

    enabled: bool = True
    max_active_tasks: int = 256
    max_tasks_per_principal: int = 32
    max_input_required_rounds: int = 5
    max_task_ttl_s: float = 300.0
    reject_deprecated_cancelled: bool = True


@dataclass
class DelegationPolicy:
    """Validated [delegation] policy configuration for multi-agent scoped delegation."""

    enabled: bool = False
    required: bool = False
    root_public_key_path: str | None = None
    audience: str | None = None
    require_holder_proof: bool = False
    revocations_path: str | None = None
    max_depth: int = 5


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
    delegation: DelegationPolicy = field(default_factory=DelegationPolicy)
    skills: SkillsPolicy = field(default_factory=SkillsPolicy)
    tasks: TasksPolicy = field(default_factory=TasksPolicy)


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


def read_bounded_regular_file(path: Path, limit: int) -> bytes:
    """Read up to limit + 1 bytes from a validated regular file descriptor."""
    def is_regular(info: os.stat_result) -> bool:
        return stat.S_ISREG(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )

    before = path.lstat()
    if not is_regular(before):
        raise OSError("Input must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        # Windows has no O_NOFOLLOW in os.open. Reject replaced entries and
        # reparse points before reading from the handle on either platform.
        after = path.lstat()
        if not is_regular(opened) or not is_regular(after) or not (
            os.path.samestat(before, opened) and os.path.samestat(opened, after)
        ):
            raise OSError("Input must be a stable regular file")
        return stream.read(limit + 1)


def _read_policy_toml(policy_path: Path) -> dict[str, Any]:
    try:
        raw_bytes = read_bounded_regular_file(policy_path, _MAX_POLICY_BYTES)
    except FileNotFoundError as exc:
        raise PolicyError("Policy file not found") from exc
    except OSError as exc:
        raise PolicyError("Could not read policy file") from exc

    if len(raw_bytes) > _MAX_POLICY_BYTES:
        raise PolicyError("Policy file exceeds maximum allowed size of 256 KiB")

    try:
        raw_text = raw_bytes.decode(encoding="utf-8-sig")
        data = tomllib.loads(raw_text)
    except UnicodeDecodeError as exc:
        raise PolicyError("Policy file must be valid UTF-8") from exc
    except (ValueError, RecursionError) as exc:
        raise PolicyError("Policy file contains invalid TOML syntax") from exc

    if not isinstance(data, dict):
        raise PolicyError("Policy file root must be a table")

    # Reject unknown top-level sections/keys
    for key in data:
        if key not in _ALLOWED_TOP_LEVEL_SECTIONS:
            raise PolicyError(f"Unknown top-level key or section: '{key}'")
    return data


def load_policy(path: str | Path, *, aggregate: bool = False) -> Policy:
    """Load and validate a gateway TOML policy file up to 256 KiB."""
    policy_path = Path(path).absolute()
    data = _read_policy_toml(policy_path)
    policy_dir = policy_path.parent.resolve()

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

    # 2. Only aggregate mode gets its downstreams from a separate configuration.
    ds = data.get("downstream", {} if aggregate else None)
    if not isinstance(ds, dict):
        raise PolicyError("[downstream] section is required and must be a table")

    for k in ds:
        if k not in ("command", "env", "cwd"):
            raise PolicyError(f"Unknown key in [downstream]: '{k}'")

    if "command" not in ds and not aggregate:
        raise PolicyError("downstream.command is required")

    downstream_command = []
    if "command" in ds:
        cmd = ds["command"]
        if not isinstance(cmd, list) or not cmd:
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

    # 9. Delegation section (optional)
    delegation = DelegationPolicy()
    if "delegation" in data:
        del_sec = data["delegation"]
        if not isinstance(del_sec, dict):
            raise PolicyError("[delegation] section must be a table")
        allowed_del_keys = {
            "enabled",
            "required",
            "root_public_key_path",
            "audience",
            "require_holder_proof",
            "revocations_path",
            "max_depth",
        }
        for k in del_sec:
            if k not in allowed_del_keys:
                raise PolicyError(f"Unknown key in [delegation]: '{k}'")

        if "enabled" in del_sec:
            if type(del_sec["enabled"]) is not bool:
                raise PolicyError("delegation.enabled must be a boolean")
            delegation.enabled = del_sec["enabled"]
        if "required" in del_sec:
            if type(del_sec["required"]) is not bool:
                raise PolicyError("delegation.required must be a boolean")
            delegation.required = del_sec["required"]
        if "require_holder_proof" in del_sec:
            if type(del_sec["require_holder_proof"]) is not bool:
                raise PolicyError("delegation.require_holder_proof must be a boolean")
            delegation.require_holder_proof = del_sec["require_holder_proof"]
        if (delegation.required or delegation.require_holder_proof) and not delegation.enabled:
            raise PolicyError("delegation.required and delegation.require_holder_proof require delegation.enabled = true")

        if "root_public_key_path" in del_sec:
            raw_rk = del_sec["root_public_key_path"]
            if not isinstance(raw_rk, str) or not raw_rk.strip():
                raise PolicyError("delegation.root_public_key_path must be a non-empty string")
            rk_p = Path(raw_rk)
            delegation.root_public_key_path = str(policy_dir / rk_p) if not rk_p.is_absolute() else str(rk_p)

        if "revocations_path" in del_sec:
            raw_rv = del_sec["revocations_path"]
            if not isinstance(raw_rv, str) or not raw_rv.strip():
                raise PolicyError("delegation.revocations_path must be a non-empty string")
            rv_p = Path(raw_rv)
            delegation.revocations_path = str(policy_dir / rv_p) if not rv_p.is_absolute() else str(rv_p)

        if "audience" in del_sec:
            raw_aud = del_sec["audience"]
            if not isinstance(raw_aud, str) or not raw_aud.strip():
                raise PolicyError("delegation.audience must be a non-empty URI string")
            from tripwire.delegation import DelegationError, canonicalize_audience

            try:
                delegation.audience = canonicalize_audience(raw_aud.strip())
            except DelegationError as exc:
                raise PolicyError(f"Invalid delegation.audience: {exc}") from None

        if "max_depth" in del_sec:
            from tripwire.delegation import MAX_DELEGATION_DEPTH

            raw_md = del_sec["max_depth"]
            if type(raw_md) is not int or raw_md < 1 or raw_md > MAX_DELEGATION_DEPTH:
                raise PolicyError(
                    f"delegation.max_depth must be an integer between 1 and {MAX_DELEGATION_DEPTH}"
                )
            delegation.max_depth = raw_md

        if delegation.enabled:
            if not delegation.root_public_key_path:
                raise PolicyError("delegation.root_public_key_path is required when delegation.enabled is true")
            if not delegation.audience:
                raise PolicyError("delegation.audience is required when delegation.enabled is true")

    skills = _parse_skills_policy(data)

    # 11. Tasks section (optional)
    tasks = TasksPolicy()
    if "tasks" in data:
        tk_sec = data["tasks"]
        if not isinstance(tk_sec, dict):
            raise PolicyError("[tasks] section must be a table")
        allowed_task_keys = {
            "enabled",
            "max_active_tasks",
            "max_tasks_per_principal",
            "max_input_required_rounds",
            "max_task_ttl_s",
            "reject_deprecated_cancelled",
        }
        for k in tk_sec:
            if k not in allowed_task_keys:
                raise PolicyError(f"Unknown key in [tasks]: '{k}'")
        if "enabled" in tk_sec:
            if type(tk_sec["enabled"]) is not bool:
                raise PolicyError("tasks.enabled must be a boolean")
            tasks.enabled = tk_sec["enabled"]
        if "reject_deprecated_cancelled" in tk_sec:
            if type(tk_sec["reject_deprecated_cancelled"]) is not bool:
                raise PolicyError("tasks.reject_deprecated_cancelled must be a boolean")
            tasks.reject_deprecated_cancelled = tk_sec["reject_deprecated_cancelled"]
        if "max_active_tasks" in tk_sec:
            val = tk_sec["max_active_tasks"]
            if type(val) is not int or val < 1 or val > 10_000:
                raise PolicyError("tasks.max_active_tasks must be an integer between 1 and 10000")
            tasks.max_active_tasks = val
        if "max_tasks_per_principal" in tk_sec:
            val = tk_sec["max_tasks_per_principal"]
            if type(val) is not int or val < 1 or val > 10_000:
                raise PolicyError("tasks.max_tasks_per_principal must be an integer between 1 and 10000")
            tasks.max_tasks_per_principal = val
        if "max_input_required_rounds" in tk_sec:
            val = tk_sec["max_input_required_rounds"]
            if type(val) is not int or val < 1 or val > 100:
                raise PolicyError("tasks.max_input_required_rounds must be an integer between 1 and 100")
            tasks.max_input_required_rounds = val
        if "max_task_ttl_s" in tk_sec:
            val = tk_sec["max_task_ttl_s"]
            if type(val) not in (int, float) or not 0 < val <= 86400:
                raise PolicyError("tasks.max_task_ttl_s must be a finite number in (0, 86400]")
            tasks.max_task_ttl_s = float(val)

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
        delegation=delegation,
        skills=skills,
        tasks=tasks,
    )


@dataclass(frozen=True, slots=True)
class BehaviorPolicyActivation:
    """One reviewed snapshot bound to immutable trusted startup context."""

    compiled: CompiledBehaviorPolicy
    _artifact: BehaviorPolicy = field(repr=False)
    single_server_id: str | None
    _reserved_names: tuple[str, ...] = field(repr=False)

    @classmethod
    def bind(
        cls,
        artifact: BehaviorPolicy,
        policy: Policy,
        *,
        single_server_id: str | None = None,
        expected_server_ids: Sequence[str] | None = None,
        expected_artifact_sha256: str | None = None,
    ) -> tuple[BehaviorPolicyActivation, ValidationResult]:
        from tripwire.behavior_policy import BehaviorPolicyError, compile_behavior_policy, validate_behavior_policy

        context = dict(
            operational_policy=policy,
            single_server_id=single_server_id,
            expected_server_ids=expected_server_ids,
            expected_artifact_sha256=expected_artifact_sha256,
        )
        result = validate_behavior_policy(artifact, require_activatable=True, **context)
        if not result.valid or not result.activatable or result.pending_checks != ("catalog_drift",):
            raise BehaviorPolicyError(
                "Behavioral policy failed startup validation", result.diagnostics, truncated=result.truncated,
            )
        compiled = compile_behavior_policy(artifact, **context)
        return cls(compiled, artifact, single_server_id, tuple(decoy["name"] for decoy in policy.decoys)), result

    def validate_catalog(self, catalogs: Mapping[str, Sequence[Mapping[str, Any]]]) -> DriftReport:
        """Apply SCHEMA's authoritative catalog checks before publishing a generation."""
        from tripwire.behavior_policy import BehaviorPolicyError, validate_behavior_policy

        result = validate_behavior_policy(
            self._artifact,
            allowed_domains=self.compiled.operational_allowed_domains,
            allowed_email_domains=self.compiled.operational_allowed_email_domains,
            reserved_tool_names=self._reserved_names,
            expected_server_ids=self.compiled.server_ids,
            catalogs=catalogs,
            catalog_complete=True,
            require_activatable=True,
        )
        if not result.valid or not result.activatable or result.pending_checks or result.drift_report is None:
            raise BehaviorPolicyError(
                "Behavioral policy rejected the complete upstream catalog",
                result.diagnostics,
                truncated=result.truncated,
            )
        return result.drift_report


def _parse_skills_policy(data: dict[str, Any]) -> SkillsPolicy:
    skills = SkillsPolicy()
    if "skills" in data:
        sk_sec = data["skills"]
        if not isinstance(sk_sec, dict):
            raise PolicyError("[skills] section must be a table")
        allowed_skill_keys = {
            "enabled",
            "allow_dynamic",
            "max_skill_bytes",
            "max_manifest_skills",
            "max_catalog_ttl_s",
        }
        for k in sk_sec:
            if k not in allowed_skill_keys:
                raise PolicyError(f"Unknown key in [skills]: '{k}'")
        if "enabled" in sk_sec:
            if type(sk_sec["enabled"]) is not bool:
                raise PolicyError("skills.enabled must be a boolean")
            skills.enabled = sk_sec["enabled"]
        if "allow_dynamic" in sk_sec:
            if type(sk_sec["allow_dynamic"]) is not bool:
                raise PolicyError("skills.allow_dynamic must be a boolean")
            skills.allow_dynamic = sk_sec["allow_dynamic"]
        if "max_skill_bytes" in sk_sec:
            val = sk_sec["max_skill_bytes"]
            if type(val) is not int or val < 1 or val > 16 * 1024 * 1024:
                raise PolicyError("skills.max_skill_bytes must be an integer between 1 and 16777216")
            skills.max_skill_bytes = val
        if "max_manifest_skills" in sk_sec:
            val = sk_sec["max_manifest_skills"]
            if type(val) is not int or val < 1 or val > 4096:
                raise PolicyError("skills.max_manifest_skills must be an integer between 1 and 4096")
            skills.max_manifest_skills = val
        if "max_catalog_ttl_s" in sk_sec:
            val = sk_sec["max_catalog_ttl_s"]
            if type(val) not in (int, float) or not 0 < val <= 3600:
                raise PolicyError("skills.max_catalog_ttl_s must be a finite number in (0, 3600]")
            skills.max_catalog_ttl_s = float(val)
    return skills


def load_skills_policy(path: str | Path) -> SkillsPolicy:
    """Load the skills section for an offline audit, with no downstream required."""
    return _parse_skills_policy(_read_policy_toml(Path(path)))
