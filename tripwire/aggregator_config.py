"""Load and validate Mora v1.6 multi-server aggregator TOML configurations."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
import re
import tomllib
from types import MappingProxyType
from typing import Any, Literal
import unicodedata
import urllib.parse

import config
from tripwire.http_proxy import HttpProxyConfigError, validate_upstream_url
from tripwire.policy import read_bounded_regular_file
from tripwire.tool_identity import ToolIdentity, ToolIdentityError

AGGREGATOR_SCHEMA_VERSION = 1
MAX_AGGREGATOR_CONFIG_BYTES = 256 * 1024  # 256 KiB
MAX_AGGREGATOR_SERVERS = 32
MAX_CONFIG_NESTING_DEPTH = 16
MAX_COMMAND_ELEMENTS = 64
MAX_COMMAND_ELEMENT_BYTES = 4096
MAX_COMMAND_TOTAL_BYTES = 32 * 1024  # 32 KiB
MAX_ENV_NAMES = 64
MAX_ENV_NAME_LENGTH = 128
MAX_URL_LENGTH = 2048

SUPPORTED_TRANSPORTS: tuple[str, ...] = ("stdio", "streamable-http")

_TOP_LEVEL_KEYS = frozenset({"schema_version", "servers"})
_COMMON_SERVER_KEYS = frozenset({"id", "transport"})
_STDIO_ONLY_KEYS = frozenset({"command", "env_names"})
_HTTP_ONLY_KEYS = frozenset({"url", "auth_token_env"})
_STDIO_KEYS = _COMMON_SERVER_KEYS | _STDIO_ONLY_KEYS
_HTTP_KEYS = _COMMON_SERVER_KEYS | _HTTP_ONLY_KEYS

_PORTABLE_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

# Reserved Mora / TripWire internal credential and configuration variable names.
# Checked statically without reading os.environ at config-load time.
RESERVED_MORA_ENV_NAMES: frozenset[str] = frozenset({
    config.AUDIT_CHAIN_ENV,
    config.CHECKPOINT_ALLOW_INSECURE_LOCALHOST_ENV,
    config.CHECKPOINT_INTERVAL_EVENTS_ENV,
    config.CHECKPOINT_LOG_ID_ENV,
    config.CHECKPOINT_PRIVATE_KEY_PATH_ENV,
    config.CHECKPOINT_PRIVATE_KEY_PEM_ENV,
    config.CHECKPOINT_PUBLIC_KEY_PATH_ENV,
    config.CHECKPOINT_STORE_PATH_ENV,
    config.CHECKPOINT_WEBHOOK_TOKEN_ENV,
    config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV,
    config.CHECKPOINT_WEBHOOK_URL_ENV,
    config.PASSTHROUGH_ENV_VAR,
    "MORA_API_TOKEN",
    "MORA_DELEGATION_PRIVATE_KEY",
    "MORA_DELEGATION_SIGNING_KEY",
    "MORA_PRIVATE_KEY",
    "MORA_PROXY_TOKEN",
    "MORA_SIGNING_KEY",
    "MORA_SIGNING_PRIVATE_KEY",
    "MORA_WORKBENCH_TOKEN",
    "TRIPWIRE_API_TOKEN",
    "TRIPWIRE_POLICY_PATH",
    "TRIPWIRE_PROXY_TOKEN",
    "TRIPWIRE_RUNTIME_DIR",
})

RESERVED_MORA_ENV_PREFIXES: tuple[str, ...] = (
    "TRIPWIRE_",
    "MORA_CHECKPOINT_",
    "MORA_DELEGATION_",
    "MORA_PROXY_",
    "MORA_SIGNING_",
    "MORA_WORKBENCH_",
)


class AggregatorConfigError(ValueError):
    """Raised when a multi-server aggregator configuration is invalid or unreadable."""


def _has_control_or_nul(text: str) -> bool:
    """Return True if text contains NUL or any Unicode control character (C0/C1)."""
    if "\x00" in text:
        return True
    for ch in text:
        if unicodedata.category(ch) == "Cc":
            return True
    return False


def _validate_server_id(server_id: Any, *, context: str) -> str:
    """Enforce the ToolIdentity server ID grammar without leaking invalid input."""
    if type(server_id) is not str:
        raise AggregatorConfigError(f"{context}: server id must be a string")
    try:
        ToolIdentity(server_id, "a")
    except ToolIdentityError as exc:
        raise AggregatorConfigError(
            f"{context}: server id must be 1-32 lowercase ASCII letters, digits or hyphens, "
            "starting with a lowercase letter"
        ) from exc
    return server_id


def _is_reserved_mora_env_name(upper_name: str) -> bool:
    """Return True if upper_name targets Mora's own signing, checkpoint, proxy or Workbench env."""
    if upper_name in RESERVED_MORA_ENV_NAMES:
        return True
    return any(upper_name.startswith(prefix) for prefix in RESERVED_MORA_ENV_PREFIXES)


def _validate_env_name(name: Any, *, context: str, field_name: str) -> str:
    """Validate a portable, non-reserved environment variable name."""
    if type(name) is not str:
        raise AggregatorConfigError(f"{context}: {field_name} entries must be strings")
    if not name or len(name) > MAX_ENV_NAME_LENGTH or _has_control_or_nul(name):
        raise AggregatorConfigError(
            f"{context}: {field_name} entry must be a 1-{MAX_ENV_NAME_LENGTH} character portable variable name"
        )
    if _PORTABLE_ENV_NAME_RE.fullmatch(name) is None:
        raise AggregatorConfigError(
            f"{context}: {field_name} entry must match portable POSIX variable syntax [A-Za-z_][A-Za-z0-9_]*"
        )
    if _is_reserved_mora_env_name(name.upper()):
        raise AggregatorConfigError(
            f"{context}: {field_name} cannot reference reserved Mora internal or credential variables"
        )
    return name


def _validate_command(command: Any, *, context: str) -> tuple[str, ...]:
    """Validate and defensively copy a bounded stdio command array."""
    if type(command) not in (list, tuple):
        raise AggregatorConfigError(f"{context}: command must be an array of strings")
    if len(command) == 0:
        raise AggregatorConfigError(f"{context}: command must not be empty")
    if len(command) > MAX_COMMAND_ELEMENTS:
        raise AggregatorConfigError(
            f"{context}: command exceeds maximum of {MAX_COMMAND_ELEMENTS} elements"
        )

    copied: list[str] = []
    total_bytes = 0
    for idx, item in enumerate(command):
        if type(item) is not str:
            raise AggregatorConfigError(f"{context}: command element {idx} must be a string")
        if _has_control_or_nul(item):
            raise AggregatorConfigError(
                f"{context}: command element {idx} contains invalid NUL or control characters"
            )
        if idx == 0 and not item.strip():
            raise AggregatorConfigError(f"{context}: command executable must not be empty")
        encoded_len = len(item.encode("utf-8"))
        if encoded_len > MAX_COMMAND_ELEMENT_BYTES:
            raise AggregatorConfigError(
                f"{context}: command element {idx} exceeds {MAX_COMMAND_ELEMENT_BYTES} bytes"
            )
        total_bytes += encoded_len
        if total_bytes > MAX_COMMAND_TOTAL_BYTES:
            raise AggregatorConfigError(
                f"{context}: total command size exceeds {MAX_COMMAND_TOTAL_BYTES} bytes"
            )
        copied.append(item)
    return tuple(copied)


def _validate_env_names(env_names: Any, *, context: str) -> tuple[str, ...]:
    """Validate and defensively copy stdio env_names, rejecting case-insensitive duplicates."""
    if type(env_names) not in (list, tuple):
        raise AggregatorConfigError(f"{context}: env_names must be an array of variable names")
    if len(env_names) > MAX_ENV_NAMES:
        raise AggregatorConfigError(
            f"{context}: env_names exceeds maximum of {MAX_ENV_NAMES} entries"
        )

    copied: list[str] = []
    seen_upper: set[str] = set()
    for item in env_names:
        validated = _validate_env_name(item, context=context, field_name="env_names")
        upper = validated.upper()
        if upper in seen_upper:
            raise AggregatorConfigError(
                f"{context}: duplicate env_names entry (case-insensitive match)"
            )
        seen_upper.add(upper)
        copied.append(validated)
    return tuple(copied)


def _validate_http_url(url: Any, *, context: str) -> str:
    """Validate a Streamable HTTP upstream URL without network or DNS access."""
    if type(url) is not str:
        raise AggregatorConfigError(f"{context}: url must be a string")
    if not url or url != url.strip() or len(url) > MAX_URL_LENGTH:
        raise AggregatorConfigError(
            f"{context}: url must be a non-empty string up to {MAX_URL_LENGTH} characters without outer whitespace"
        )
    if _has_control_or_nul(url) or any(ch.isspace() for ch in url):
        raise AggregatorConfigError(f"{context}: url contains invalid whitespace or control characters")
    if "?" in url or "#" in url:
        raise AggregatorConfigError(f"{context}: url must not include query strings or fragments")

    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise AggregatorConfigError(f"{context}: url is malformed") from exc

    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise AggregatorConfigError(f"{context}: url must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise AggregatorConfigError(f"{context}: url must not include query strings or fragments")

    try:
        validate_upstream_url(url, allow_insecure_upstream=False)
    except HttpProxyConfigError as exc:
        raise AggregatorConfigError(
            f"{context}: url must be an HTTPS endpoint or a loopback HTTP endpoint without credentials or fragments"
        ) from exc
    return url


@dataclass(frozen=True, slots=True)
class StdioUpstreamConfig:
    """Immutable validated configuration for an upstream stdio MCP server."""

    id: str
    command: tuple[str, ...] = field(repr=False)
    env_names: tuple[str, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        """Validate fields and store immutable defensive copies."""
        context = "stdio server"
        validated_id = _validate_server_id(self.id, context=context)
        validated_cmd = _validate_command(self.command, context=f"server '{validated_id}'")
        validated_env = _validate_env_names(self.env_names, context=f"server '{validated_id}'")
        object.__setattr__(self, "id", validated_id)
        object.__setattr__(self, "command", validated_cmd)
        object.__setattr__(self, "env_names", validated_env)

    @property
    def transport(self) -> Literal["stdio"]:
        """Return the fixed transport identifier for stdio upstreams."""
        return "stdio"


@dataclass(frozen=True, slots=True)
class HttpUpstreamConfig:
    """Immutable validated configuration for an upstream Streamable HTTP MCP server."""

    id: str
    url: str = field(repr=False)
    auth_token_env: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Validate fields without reading environment values or opening connections."""
        context = "streamable-http server"
        validated_id = _validate_server_id(self.id, context=context)
        validated_url = _validate_http_url(self.url, context=f"server '{validated_id}'")
        validated_token_env: str | None = None
        if self.auth_token_env is not None:
            validated_token_env = _validate_env_name(
                self.auth_token_env,
                context=f"server '{validated_id}'",
                field_name="auth_token_env",
            )
        object.__setattr__(self, "id", validated_id)
        object.__setattr__(self, "url", validated_url)
        object.__setattr__(self, "auth_token_env", validated_token_env)

    @property
    def transport(self) -> Literal["streamable-http"]:
        """Return the fixed transport identifier for Streamable HTTP upstreams."""
        return "streamable-http"


UpstreamServerConfig = StdioUpstreamConfig | HttpUpstreamConfig


@dataclass(frozen=True, slots=True)
class AggregatorConfig:
    """Immutable validated multi-server gateway configuration snapshot."""

    schema_version: int
    servers: tuple[UpstreamServerConfig, ...]
    _by_id: Mapping[str, UpstreamServerConfig] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate schema version, bounded server count, and unique server IDs."""
        if type(self.schema_version) is not int or self.schema_version != AGGREGATOR_SCHEMA_VERSION:
            raise AggregatorConfigError(
                f"schema_version must be integer {AGGREGATOR_SCHEMA_VERSION}"
            )
        if type(self.servers) not in (list, tuple):
            raise AggregatorConfigError("servers must be a sequence of upstream server configurations")
        if len(self.servers) == 0 or len(self.servers) > MAX_AGGREGATOR_SERVERS:
            raise AggregatorConfigError(
                f"servers must contain between 1 and {MAX_AGGREGATOR_SERVERS} entries"
            )

        copied_servers: list[UpstreamServerConfig] = []
        by_id: dict[str, UpstreamServerConfig] = {}
        for idx, server in enumerate(self.servers, start=1):
            if type(server) not in (StdioUpstreamConfig, HttpUpstreamConfig):
                raise AggregatorConfigError(
                    f"server entry {idx} must be StdioUpstreamConfig or HttpUpstreamConfig"
                )
            if server.id in by_id:
                raise AggregatorConfigError(
                    f"server entry {idx}: duplicate server id '{server.id}'"
                )
            by_id[server.id] = server
            copied_servers.append(server)

        object.__setattr__(self, "servers", tuple(copied_servers))
        object.__setattr__(self, "_by_id", MappingProxyType(by_id))

    @property
    def servers_by_id(self) -> Mapping[str, UpstreamServerConfig]:
        """Return a read-only mapping from configured server ID to upstream config."""
        return self._by_id

    @property
    def server_ids(self) -> tuple[str, ...]:
        """Return configured server IDs in declaration order."""
        return tuple(server.id for server in self.servers)

    def get_server(self, server_id: str) -> UpstreamServerConfig | None:
        """Look up an upstream configuration by exact server ID, or return None."""
        if type(server_id) is not str:
            return None
        return self._by_id.get(server_id)


def _check_nesting_depth(root: Any, max_depth: int) -> None:
    """Iteratively reject parsed TOML structures deeper than max_depth."""
    stack: list[tuple[Any, int]] = [(root, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > max_depth:
            raise AggregatorConfigError(
                f"Aggregator configuration exceeds maximum nesting depth of {max_depth}"
            )
        if isinstance(node, dict):
            for value in node.values():
                if isinstance(value, (dict, list)):
                    stack.append((value, depth + 1))
        elif isinstance(node, list):
            for item in node:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _read_aggregator_toml(config_path: Path) -> dict[str, Any]:
    """Read, bound-check, UTF-8 decode, and parse a regular TOML file safely."""
    try:
        raw_bytes = read_bounded_regular_file(config_path, MAX_AGGREGATOR_CONFIG_BYTES)
    except FileNotFoundError as exc:
        raise AggregatorConfigError("Aggregator configuration file not found") from exc
    except (OSError, ValueError) as exc:
        raise AggregatorConfigError("Could not read aggregator configuration file") from exc

    if len(raw_bytes) > MAX_AGGREGATOR_CONFIG_BYTES:
        raise AggregatorConfigError("Aggregator configuration exceeds 256 KiB limit")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AggregatorConfigError("Aggregator configuration must be valid UTF-8") from exc

    try:
        data = tomllib.loads(raw_text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as exc:
        raise AggregatorConfigError("Aggregator configuration contains invalid TOML syntax") from exc

    if not isinstance(data, dict):
        raise AggregatorConfigError("Aggregator configuration root must be a TOML table")

    _check_nesting_depth(data, MAX_CONFIG_NESTING_DEPTH)
    return data


def _parse_server_entry(entry: Any, index: int) -> UpstreamServerConfig:
    """Validate one [[servers]] TOML table into an immutable transport config."""
    context = f"server entry {index}"
    if not isinstance(entry, dict):
        raise AggregatorConfigError(f"{context} must be a TOML table")

    if "transport" not in entry:
        raise AggregatorConfigError(f"{context}: transport is required")
    transport = entry["transport"]
    if type(transport) is not str or transport not in SUPPORTED_TRANSPORTS:
        raise AggregatorConfigError(
            f"{context}: transport must be one of {', '.join(SUPPORTED_TRANSPORTS)}"
        )

    if transport == "stdio":
        allowed_keys = _STDIO_KEYS
        conflicting_keys = _HTTP_ONLY_KEYS
    else:
        allowed_keys = _HTTP_KEYS
        conflicting_keys = _STDIO_ONLY_KEYS

    for key in entry:
        if key in conflicting_keys:
            raise AggregatorConfigError(
                f"{context}: transport '{transport}' cannot include '{key}' field"
            )
        if key not in allowed_keys:
            raise AggregatorConfigError(f"{context}: unknown configuration key")

    if "id" not in entry:
        raise AggregatorConfigError(f"{context}: id is required")
    server_id = _validate_server_id(entry["id"], context=context)

    if transport == "stdio":
        if "command" not in entry:
            raise AggregatorConfigError(f"{context}: command is required for stdio transport")
        raw_command = entry["command"]
        if type(raw_command) is not list:
            raise AggregatorConfigError(f"{context}: command must be an array of strings")
        raw_env_names: Sequence[Any] = ()
        if "env_names" in entry:
            if type(entry["env_names"]) is not list:
                raise AggregatorConfigError(
                    f"{context}: env_names must be an array of variable names"
                )
            raw_env_names = entry["env_names"]
        return StdioUpstreamConfig(
            id=server_id,
            command=tuple(raw_command),
            env_names=tuple(raw_env_names),
        )

    if "url" not in entry:
        raise AggregatorConfigError(f"{context}: url is required for streamable-http transport")
    raw_token_env: Any = None
    if "auth_token_env" in entry:
        raw_token_env = entry["auth_token_env"]
        if type(raw_token_env) is not str:
            raise AggregatorConfigError(f"{context}: auth_token_env must be a string")
    return HttpUpstreamConfig(
        id=server_id,
        url=entry["url"],
        auth_token_env=raw_token_env,
    )


def load_aggregator_config(path: str | Path) -> AggregatorConfig:
    """Load and strictly validate a multi-server TOML configuration up to 256 KiB."""
    if not isinstance(path, (str, Path)) or (isinstance(path, str) and not path.strip()):
        raise AggregatorConfigError("Aggregator configuration path must be a non-empty file path")
    if isinstance(path, str) and _has_control_or_nul(path):
        raise AggregatorConfigError("Aggregator configuration path contains invalid control characters")

    try:
        config_path = Path(path).absolute()
    except (OSError, ValueError) as exc:
        raise AggregatorConfigError("Invalid aggregator configuration path") from exc

    data = _read_aggregator_toml(config_path)

    for key in data:
        if key not in _TOP_LEVEL_KEYS:
            raise AggregatorConfigError("Unknown top-level configuration key")

    if "schema_version" not in data:
        raise AggregatorConfigError("schema_version is required")
    schema_version = data["schema_version"]
    if type(schema_version) is not int or schema_version != AGGREGATOR_SCHEMA_VERSION:
        raise AggregatorConfigError(f"schema_version must be integer {AGGREGATOR_SCHEMA_VERSION}")

    if "servers" not in data:
        raise AggregatorConfigError("servers array is required")
    raw_servers = data["servers"]
    if type(raw_servers) is not list:
        raise AggregatorConfigError("servers must be an array of tables")
    if len(raw_servers) == 0 or len(raw_servers) > MAX_AGGREGATOR_SERVERS:
        raise AggregatorConfigError(
            f"servers must contain between 1 and {MAX_AGGREGATOR_SERVERS} entries"
        )

    parsed_servers: list[UpstreamServerConfig] = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(raw_servers, start=1):
        server_cfg = _parse_server_entry(entry, index)
        if server_cfg.id in seen_ids:
            raise AggregatorConfigError(
                f"server entry {index}: duplicate server id '{server_cfg.id}'"
            )
        seen_ids.add(server_cfg.id)
        parsed_servers.append(server_cfg)

    return AggregatorConfig(schema_version=schema_version, servers=tuple(parsed_servers))
