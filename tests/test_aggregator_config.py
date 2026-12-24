"""Offline unit and security boundary tests for Mora v1.6 aggregator config loading."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import os
from pathlib import Path
import socket
import subprocess
import urllib.request

import httpx
import pytest

from tripwire.aggregator_config import (
    AGGREGATOR_SCHEMA_VERSION,
    MAX_AGGREGATOR_CONFIG_BYTES,
    MAX_AGGREGATOR_SERVERS,
    MAX_COMMAND_ELEMENT_BYTES,
    MAX_COMMAND_ELEMENTS,
    MAX_COMMAND_TOTAL_BYTES,
    MAX_ENV_NAME_LENGTH,
    MAX_ENV_NAMES,
    MAX_URL_LENGTH,
    AggregatorConfig,
    AggregatorConfigError,
    HttpUpstreamConfig,
    StdioUpstreamConfig,
    load_aggregator_config,
)
from tripwire.policy import load_policy


REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_config(tmp_path: Path, text: str, name: str = "aggregator.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def _stdio_toml(server_id: str) -> str:
    return (
        f'[[servers]]\nid = "{server_id}"\ntransport = "stdio"\n'
        'command = ["python", "tools_server.py"]\n'
    )


def _http_toml(server_id: str, url: str = "https://mcp.example.com/mcp") -> str:
    return (
        f'[[servers]]\nid = "{server_id}"\ntransport = "streamable-http"\n'
        f'url = "{url}"\n'
    )


def test_load_valid_stdio_http_and_mixed_configs(tmp_path: Path) -> None:
    stdio_path = _write_config(
        tmp_path,
        'schema_version = 1\n'
        '[[servers]]\n'
        'id = "fs"\n'
        'transport = "stdio"\n'
        'command = ["python", "tools_server.py", "--readonly"]\n'
        'env_names = ["MORA_FS_ROOT", "HOME"]\n',
        "stdio.toml",
    )
    stdio_cfg = load_aggregator_config(stdio_path)
    assert stdio_cfg.schema_version == AGGREGATOR_SCHEMA_VERSION
    assert stdio_cfg.server_ids == ("fs",)
    fs = stdio_cfg.get_server("fs")
    assert isinstance(fs, StdioUpstreamConfig)
    assert fs.transport == "stdio"
    assert fs.command == ("python", "tools_server.py", "--readonly")
    assert fs.env_names == ("MORA_FS_ROOT", "HOME")

    http_path = _write_config(
        tmp_path,
        'schema_version = 1\n'
        '[[servers]]\n'
        'id = "local-http"\n'
        'transport = "streamable-http"\n'
        'url = "http://127.0.0.1:8080/mcp"\n'
        'auth_token_env = "MORA_LOCAL_TOKEN"\n',
        "http.toml",
    )
    http_cfg = load_aggregator_config(http_path)
    local = http_cfg.get_server("local-http")
    assert isinstance(local, HttpUpstreamConfig)
    assert local.transport == "streamable-http"
    assert local.url == "http://127.0.0.1:8080/mcp"
    assert local.auth_token_env == "MORA_LOCAL_TOKEN"

    mixed_cfg = load_aggregator_config(REPO_ROOT / "docs" / "examples" / "aggregator.toml")
    assert mixed_cfg.server_ids == ("fs", "gh")
    assert isinstance(mixed_cfg.get_server("fs"), StdioUpstreamConfig)
    gh = mixed_cfg.get_server("gh")
    assert isinstance(gh, HttpUpstreamConfig)
    assert gh.auth_token_env == "MORA_GITHUB_TOKEN"
    assert mixed_cfg.get_server("missing") is None


@pytest.mark.parametrize("count", [1, 20, MAX_AGGREGATOR_SERVERS])
def test_valid_server_count_boundaries(tmp_path: Path, count: int) -> None:
    blocks = [_stdio_toml(f"srv-{idx}") for idx in range(count)]
    path = _write_config(tmp_path, "schema_version = 1\n" + "\n".join(blocks), f"n{count}.toml")
    cfg = load_aggregator_config(path)
    assert len(cfg.servers) == count


def test_zero_and_excess_server_counts_rejected(tmp_path: Path) -> None:
    zero_path = _write_config(tmp_path, "schema_version = 1\nservers = []\n", "zero.toml")
    with pytest.raises(AggregatorConfigError, match="between 1 and 32"):
        load_aggregator_config(zero_path)

    blocks = [_stdio_toml(f"srv-{idx}") for idx in range(MAX_AGGREGATOR_SERVERS + 1)]
    excess_path = _write_config(tmp_path, "schema_version = 1\n" + "\n".join(blocks), "excess.toml")
    with pytest.raises(AggregatorConfigError, match="between 1 and 32"):
        load_aggregator_config(excess_path)


def test_duplicate_and_invalid_server_ids_rejected(tmp_path: Path) -> None:
    dup_path = _write_config(
        tmp_path,
        "schema_version = 1\n" + _stdio_toml("gh") + _http_toml("gh"),
        "dup.toml",
    )
    with pytest.raises(AggregatorConfigError, match="duplicate server id"):
        load_aggregator_config(dup_path)

    for bad_id in (
        '""',
        '"GitHub"',
        '"01server"',
        '"_server"',
        '"my_server"',
        '"server__name"',
        '"server.name"',
        f'"{"a" * 33}"',
        "123",
        "true",
    ):
        path = _write_config(
            tmp_path,
            f'schema_version = 1\n[[servers]]\nid = {bad_id}\ntransport = "stdio"\ncommand = ["python"]\n',
            "bad_id.toml",
        )
        with pytest.raises(AggregatorConfigError, match="server id"):
            load_aggregator_config(path)


@pytest.mark.parametrize("raw_version", ["0", "2", "-1", '"1"', "1.0", "true", "false"])
def test_unsupported_schema_version_rejected(tmp_path: Path, raw_version: str) -> None:
    path = _write_config(
        tmp_path,
        f"schema_version = {raw_version}\n" + _stdio_toml("fs"),
    )
    with pytest.raises(AggregatorConfigError, match="schema_version"):
        load_aggregator_config(path)


@pytest.mark.parametrize("raw_transport", ['"sse"', '"http"', '"websocket"', '"STDIO"', '""', "123", "true"])
def test_unsupported_transport_rejected(tmp_path: Path, raw_transport: str) -> None:
    path = _write_config(
        tmp_path,
        f'schema_version = 1\n[[servers]]\nid = "s1"\ntransport = {raw_transport}\ncommand = ["python"]\n',
    )
    with pytest.raises(AggregatorConfigError, match="transport"):
        load_aggregator_config(path)


@pytest.mark.parametrize(
    "text",
    [
        _stdio_toml("fs"),  # missing schema_version
        "schema_version = 1\n",  # missing servers
        'schema_version = 1\nextra = true\n' + _stdio_toml("fs"),
        'schema_version = 1\nservers = "fs"\n',
        'schema_version = 1\n[[servers]]\ntransport = "stdio"\ncommand = ["python"]\n',  # missing id
        'schema_version = 1\n[[servers]]\nid = "fs"\ncommand = ["python"]\n',  # missing transport
        'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\n',  # missing command
        'schema_version = 1\n[[servers]]\nid = "gh"\ntransport = "streamable-http"\n',  # missing url
        'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\ncommand = ["python"]\nunknown = 1\n',
        'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\ncommand = ["python"]\nurl = "https://mcp.example.com/mcp"\n',
        'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\ncommand = ["python"]\nauth_token_env = "TOKEN"\n',
        'schema_version = 1\n[[servers]]\nid = "gh"\ntransport = "streamable-http"\nurl = "https://mcp.example.com/mcp"\ncommand = ["python"]\n',
        'schema_version = 1\n[[servers]]\nid = "gh"\ntransport = "streamable-http"\nurl = "https://mcp.example.com/mcp"\nenv_names = ["TOKEN"]\n',
        'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\ncommand = ["python"]\n[servers.env]\nTOKEN = "inline"\n',
    ],
)
def test_missing_unknown_and_conflicting_fields_rejected(tmp_path: Path, text: str) -> None:
    with pytest.raises(AggregatorConfigError):
        load_aggregator_config(_write_config(tmp_path, text))


@pytest.mark.parametrize(
    "cmd_literal",
    [
        '"python"',
        "[]",
        '[""]',
        '["   ", "server.py"]',
        '["python", 1]',
        '["python", true]',
        '["python\\u0000", "server.py"]',
        '["python", "arg\\nline"]',
        '["python", "arg\\u001b"]',
        '["python", "arg\\u007f"]',
        '["python", "arg\\u0085"]',
        "[" + ", ".join(f'"a{i}"' for i in range(MAX_COMMAND_ELEMENTS + 1)) + "]",
        f'["python", "{"x" * (MAX_COMMAND_ELEMENT_BYTES + 1)}"]',
    ],
)
def test_invalid_commands_rejected(tmp_path: Path, cmd_literal: str) -> None:
    path = _write_config(
        tmp_path,
        f'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\ncommand = {cmd_literal}\n',
    )
    with pytest.raises(AggregatorConfigError):
        load_aggregator_config(path)


def test_command_total_bytes_bound_enforced() -> None:
    arg = "x" * MAX_COMMAND_ELEMENT_BYTES
    # 9 elements * 4096 bytes = 36864 > 32768
    with pytest.raises(AggregatorConfigError, match="total command size"):
        StdioUpstreamConfig(id="fs", command=("python",) + (arg,) * 8)


@pytest.mark.parametrize(
    "env_literal",
    [
        '"FOO"',
        '{ FOO = "secret" }',
        "[123]",
        '[""]',
        '["1BAD"]',
        '["BAD-NAME"]',
        '["BAD=VAL"]',
        '["$FOO"]',
        '["%FOO%"]',
        f'["{"A" * (MAX_ENV_NAME_LENGTH + 1)}"]',
        '["DUP", "DUP"]',
        '["API_KEY", "api_key"]',
        "[" + ", ".join(f'"VAR_{i}"' for i in range(MAX_ENV_NAMES + 1)) + "]",
    ],
)
def test_invalid_env_names_rejected(tmp_path: Path, env_literal: str) -> None:
    path = _write_config(
        tmp_path,
        f'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\n'
        f'command = ["python"]\nenv_names = {env_literal}\n',
    )
    with pytest.raises(AggregatorConfigError):
        load_aggregator_config(path)


@pytest.mark.parametrize(
    "reserved_name",
    [
        "TRIPWIRE_PROXY_TOKEN",
        "tripwire_proxy_token",
        "TRIPWIRE_API_TOKEN",
        "TRIPWIRE_CHECKPOINT_PRIVATE_KEY_PEM",
        "TRIPWIRE_CHECKPOINT_WEBHOOK_TOKEN",
        "TRIPWIRE_PASSTHROUGH_ENV",
        "MORA_PROXY_TOKEN",
        "MORA_API_TOKEN",
        "MORA_WORKBENCH_TOKEN",
        "MORA_SIGNING_KEY",
        "MORA_CHECKPOINT_TOKEN",
        "MORA_DELEGATION_PRIVATE_KEY",
    ],
)
def test_reserved_mora_credential_env_names_rejected(tmp_path: Path, reserved_name: str) -> None:
    stdio_path = _write_config(
        tmp_path,
        f'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\n'
        f'command = ["python"]\nenv_names = ["{reserved_name}"]\n',
        "reserved_stdio.toml",
    )
    with pytest.raises(AggregatorConfigError, match="reserved Mora"):
        load_aggregator_config(stdio_path)

    http_path = _write_config(
        tmp_path,
        f'schema_version = 1\n[[servers]]\nid = "gh"\ntransport = "streamable-http"\n'
        f'url = "https://mcp.example.com/mcp"\nauth_token_env = "{reserved_name}"\n',
        "reserved_http.toml",
    )
    with pytest.raises(AggregatorConfigError, match="reserved Mora"):
        load_aggregator_config(http_path)


@pytest.mark.parametrize(
    "url",
    [
        "https://mcp.example.com/mcp",
        "http://localhost:8080/mcp",
        "http://127.0.0.1:8080/mcp",
        "http://[::1]:8080/mcp",
    ],
)
def test_valid_http_urls_accepted(tmp_path: Path, url: str) -> None:
    path = _write_config(tmp_path, "schema_version = 1\n" + _http_toml("gh", url))
    cfg = load_aggregator_config(path)
    server = cfg.get_server("gh")
    assert isinstance(server, HttpUpstreamConfig)
    assert server.url == url


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        " https://mcp.example.com/mcp",
        "https://mcp.example.com/mcp ",
        "http://mcp.example.com/mcp",
        "http://10.0.0.5:8080/mcp",
        "http://192.168.1.10/mcp",
        "http://0.0.0.0:8080/mcp",
        "http://[::ffff:127.0.0.1]:8080/mcp",
        "ftp://mcp.example.com/mcp",
        "ws://mcp.example.com/mcp",
        "https://",
        "https://mcp.example.com:0/mcp",
        "https://mcp.example.com:99999/mcp",
        "https://user:secret@mcp.example.com/mcp",
        "https://@mcp.example.com/mcp",
        "https://mcp.example.com/mcp#frag",
        "https://mcp.example.com/mcp#",
        "https://mcp.example.com/mcp?token=secret",
        "https://mcp.example.com/mcp?foo=bar",
        "https://mcp.example.com/mcp?",
        "https://mcp.example.com/mcp\n",
        "https://mcp.example.com/mcp\x00",
        "https://mcp.example.com/" + ("a" * MAX_URL_LENGTH),
    ],
)
def test_invalid_http_urls_rejected(tmp_path: Path, bad_url: str) -> None:
    with pytest.raises(AggregatorConfigError):
        HttpUpstreamConfig(id="gh", url=bad_url)

    if "\n" not in bad_url and "\x00" not in bad_url:
        path = _write_config(tmp_path, "schema_version = 1\n" + _http_toml("gh", bad_url))
        with pytest.raises(AggregatorConfigError):
            load_aggregator_config(path)


def test_file_size_boundaries_and_file_type_checks(tmp_path: Path) -> None:
    prefix = "schema_version = 1\n" + _stdio_toml("fs")
    prefix_bytes = prefix.encode("utf-8")
    exact_pad = "#" * (MAX_AGGREGATOR_CONFIG_BYTES - len(prefix_bytes))
    exact_path = tmp_path / "exact.toml"
    exact_path.write_bytes(prefix_bytes + exact_pad.encode("utf-8"))
    assert exact_path.stat().st_size == MAX_AGGREGATOR_CONFIG_BYTES
    assert load_aggregator_config(exact_path).server_ids == ("fs",)

    over_path = tmp_path / "over.toml"
    over_path.write_bytes(prefix_bytes + (exact_pad + "#").encode("utf-8"))
    assert over_path.stat().st_size == MAX_AGGREGATOR_CONFIG_BYTES + 1
    with pytest.raises(AggregatorConfigError, match="256 KiB"):
        load_aggregator_config(over_path)

    with pytest.raises(AggregatorConfigError, match="not found"):
        load_aggregator_config(tmp_path / "missing.toml")

    with pytest.raises(AggregatorConfigError):
        load_aggregator_config(tmp_path)


def test_malformed_toml_invalid_utf8_and_excessive_nesting_rejected(tmp_path: Path) -> None:
    malformed = _write_config(tmp_path, 'schema_version = 1\n[[servers]\nid = "fs"\n', "bad.toml")
    with pytest.raises(AggregatorConfigError, match="invalid TOML"):
        load_aggregator_config(malformed)

    bad_utf8 = tmp_path / "bad_utf8.toml"
    bad_utf8.write_bytes(b"\xff\xfeschema_version = 1\n")
    with pytest.raises(AggregatorConfigError, match="UTF-8"):
        load_aggregator_config(bad_utf8)

    bom_path = tmp_path / "bom.toml"
    bom_path.write_bytes(b"\xef\xbb\xbfschema_version = 1\n" + _stdio_toml("fs").encode("utf-8"))
    with pytest.raises(AggregatorConfigError):
        load_aggregator_config(bom_path)

    moderate_nest = "[" * 20 + "1" + "]" * 20
    nest_path = _write_config(
        tmp_path,
        f"schema_version = 1\n{_stdio_toml('fs')}extra = {moderate_nest}\n",
        "nest20.toml",
    )
    with pytest.raises(AggregatorConfigError, match="nesting depth"):
        load_aggregator_config(nest_path)

    deep_nest = "[" * 1200 + "1" + "]" * 1200
    deep_path = _write_config(
        tmp_path,
        f"schema_version = 1\n{_stdio_toml('fs')}extra = {deep_nest}\n",
        "nest1200.toml",
    )
    with pytest.raises(AggregatorConfigError, match="invalid TOML"):
        load_aggregator_config(deep_path)


def test_immutability_and_defensive_copying(tmp_path: Path) -> None:
    cmd = ["python", "tools_server.py"]
    envs = ["MORA_FS_ROOT"]
    stdio = StdioUpstreamConfig(id="fs", command=cmd, env_names=envs)
    http = HttpUpstreamConfig(id="gh", url="https://mcp.example.com/mcp", auth_token_env="MORA_GITHUB_TOKEN")
    servers = [stdio, http]
    cfg = AggregatorConfig(schema_version=1, servers=servers)

    cmd.append("--mutated")
    envs.append("MUTATED")
    servers.pop()

    assert stdio.command == ("python", "tools_server.py")
    assert stdio.env_names == ("MORA_FS_ROOT",)
    assert len(cfg.servers) == 2

    with pytest.raises(FrozenInstanceError):
        cfg.schema_version = 2  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        stdio.id = "other"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        http.url = "https://other.example.com/mcp"  # type: ignore[misc]
    with pytest.raises(TypeError):
        cfg.servers_by_id["fs"] = http  # type: ignore[index]


def test_no_credential_reads_or_disclosure_in_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_tok = "SECRET_GITHUB_VALUE_999"
    monkeypatch.setenv("MORA_GITHUB_TOKEN", secret_tok)
    monkeypatch.setenv("MORA_FS_ROOT", "SECRET_FS_ROOT_888")

    def forbid_getenv(*args: object, **kwargs: object) -> str:
        raise AssertionError("aggregator config loader must not read environment variables")

    monkeypatch.setattr(os, "getenv", forbid_getenv)

    valid_path = _write_config(
        tmp_path,
        'schema_version = 1\n'
        '[[servers]]\nid = "fs"\ntransport = "stdio"\ncommand = ["python", "tools_server.py"]\n'
        'env_names = ["MORA_FS_ROOT"]\n'
        '[[servers]]\nid = "gh"\ntransport = "streamable-http"\n'
        'url = "https://mcp.example.com/mcp"\nauth_token_env = "MORA_GITHUB_TOKEN"\n',
        "valid.toml",
    )
    cfg = load_aggregator_config(valid_path)
    assert secret_tok not in repr(cfg)
    assert "SECRET_FS_ROOT_888" not in repr(cfg)

    for bad_text, secret_marker in (
        (
            'schema_version = 1\n[[servers]]\nid = "gh"\ntransport = "streamable-http"\n'
            'url = "https://user:INLINE_URL_SECRET_111@mcp.example.com/mcp"\n',
            "INLINE_URL_SECRET_111",
        ),
        (
            'schema_version = 1\n[[servers]]\nid = "gh"\ntransport = "streamable-http"\n'
            'url = "https://mcp.example.com/mcp?api_key=QUERY_SECRET_222"\n',
            "QUERY_SECRET_222",
        ),
        (
            'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\n'
            'command = ["python"]\n[servers.env]\nTOKEN = "INLINE_ENV_SECRET_333"\n',
            "INLINE_ENV_SECRET_333",
        ),
        (
            'schema_version = 1\n[[servers]]\nid = "fs"\ntransport = "stdio"\n'
            'command = ["", "CMD_SECRET_444"]\n',
            "CMD_SECRET_444",
        ),
        (
            'schema_version = 1\nbad = "RAW_TOML_SECRET_555\n',
            "RAW_TOML_SECRET_555",
        ),
    ):
        bad_path = _write_config(tmp_path, bad_text, "bad_secret.toml")
        with pytest.raises(AggregatorConfigError) as exc_info:
            load_aggregator_config(bad_path)
        assert secret_marker not in str(exc_info.value)
        assert secret_marker not in repr(exc_info.value)


def test_no_network_dns_or_subprocess_side_effects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("network, DNS, and process execution are forbidden during config loading")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "call", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(httpx, "Client", forbidden)
    monkeypatch.setattr(httpx, "AsyncClient", forbidden)

    cfg = load_aggregator_config(REPO_ROOT / "docs" / "examples" / "aggregator.toml")
    assert cfg.server_ids == ("fs", "gh")


def test_atomic_rejection_and_single_server_policy_compatibility(tmp_path: Path) -> None:
    previous = current = load_aggregator_config(REPO_ROOT / "docs" / "examples" / "aggregator.toml")
    bad_multi = _write_config(
        tmp_path,
        "schema_version = 1\n" + _stdio_toml("fs") + _http_toml("gh", "http://remote.example.com/mcp"),
        "bad_multi.toml",
    )
    with pytest.raises(AggregatorConfigError):
        current = load_aggregator_config(bad_multi)
    assert current is previous
    assert current.server_ids == ("fs", "gh")

    single_policy = load_policy(REPO_ROOT / "docs" / "examples" / "policy.toml")
    assert single_policy.downstream_command == ["python", "tools_server.py"]


def test_representations_omit_command_url_and_credential_references(tmp_path: Path) -> None:
    cmd_marker = "SYNTH_CMD_ARG_MARKER_701"
    env_marker = "SYNTH_ENV_REF_MARKER_702"
    url_marker = "SYNTH_URL_PATH_MARKER_703"
    token_env_marker = "SYNTH_TOKEN_ENV_MARKER_704"

    path = _write_config(
        tmp_path,
        'schema_version = 1\n'
        '[[servers]]\n'
        'id = "fs"\n'
        'transport = "stdio"\n'
        f'command = ["python", "tools_server.py", "--marker={cmd_marker}"]\n'
        f'env_names = ["{env_marker}"]\n'
        '[[servers]]\n'
        'id = "gh"\n'
        'transport = "streamable-http"\n'
        f'url = "https://mcp.example.com/{url_marker}/mcp"\n'
        f'auth_token_env = "{token_env_marker}"\n',
        "repr_hygiene.toml",
    )
    cfg = load_aggregator_config(path)
    stdio = cfg.get_server("fs")
    http = cfg.get_server("gh")
    assert isinstance(stdio, StdioUpstreamConfig)
    assert isinstance(http, HttpUpstreamConfig)

    for rendered in (repr(stdio), str(stdio), repr(http), str(http), repr(cfg), str(cfg)):
        for marker in (cmd_marker, env_marker, url_marker, token_env_marker):
            assert marker not in rendered

    assert "id='fs'" in repr(stdio)
    assert "id='gh'" in repr(http)
    assert "schema_version=1" in repr(cfg)
    assert stdio == StdioUpstreamConfig(
        id="fs",
        command=("python", "tools_server.py", f"--marker={cmd_marker}"),
        env_names=(env_marker,),
    )
    assert http == HttpUpstreamConfig(
        id="gh",
        url=f"https://mcp.example.com/{url_marker}/mcp",
        auth_token_env=token_env_marker,
    )
