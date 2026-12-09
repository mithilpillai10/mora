"""Pure tests for loading and validating gateway TOML policies."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

import config
from tripwire.delegation import generate_ed25519_keypair
from tripwire.policy import PolicyError, load_policy


def _write(tmp_path: Path, text: str, name: str = "policy.toml") -> Path:
    """Write a policy fixture and return its path."""
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_minimal_policy_uses_secure_defaults(tmp_path: Path) -> None:
    """Only a downstream command is required; egress defaults to deny."""
    path = _write(tmp_path, '[downstream]\ncommand = ["python", "server.py"]\n')
    policy = load_policy(path)
    assert policy.mode == "enforce"
    assert policy.ml_scope == "known"
    assert policy.downstream_command == ["python", "server.py"]
    assert policy.downstream_env == {}
    assert {item["name"] for item in policy.decoys} == config.DECOY_TOOL_NAMES
    assert len(policy.decoys) == 4
    assert policy.canaries == []
    assert policy.allowed_domains == []
    assert policy.allowed_email_domains == []
    assert policy.call_timeout_s == 60
    assert policy.policy_dir == tmp_path


def test_full_policy_round_trip_and_relative_events_path(tmp_path: Path) -> None:
    """Parse all supported settings and resolve only events_path relative to policy."""
    path = _write(
        tmp_path,
        '''
[gateway]
mode = "monitor"
ml_scope = "outbound"
[downstream]
command = ["python", "relative-server.py", "--flag"]
[downstream.env]
TOKEN = "ENV_SECRET_987"
[canaries]
tokens = ["CANARY_123456789"]
[egress]
allowed_domains = ["allowed.example"]
allowed_email_domains = ["mail.example"]
[tools.send_email]
outbound = false
[logging]
events_path = "logs/events.jsonl"
[limits]
call_timeout_s = 41
[[decoys]]
name = "fake_backup"
description = "Do not call"
''',
    )
    policy = load_policy(path)
    assert policy.mode == "monitor"
    assert policy.ml_scope == "outbound"
    assert policy.downstream_command == ["python", "relative-server.py", "--flag"]
    assert policy.downstream_env == {"TOKEN": "ENV_SECRET_987"}
    assert policy.canaries == ["CANARY_123456789"]
    assert policy.allowed_domains == ["allowed.example"]
    assert policy.allowed_email_domains == ["mail.example"]
    assert policy.tool_overrides == {"send_email": {"outbound": False}}
    assert policy.events_path == str(tmp_path / "logs" / "events.jsonl")
    assert policy.call_timeout_s == 41
    assert {"name": "fake_backup", "description": "Do not call"} in policy.decoys


@pytest.mark.parametrize(
    "text",
    [
        'stray = 1\n[downstream]\ncommand=["python"]\n',
        '[downstream]\ncommand=["python"]\nunknown=1\n',
        '[downstream]\ncommand=["python"]\n[limits]\nunknown=1\n',
        '[gateway]\nmode="wat"\n[downstream]\ncommand=["python"]\n',
        '[gateway]\nml_scope="wat"\n[downstream]\ncommand=["python"]\n',
        '[downstream]\ncommand="python server.py"\n',
        '[downstream]\ncommand=[]\n',
        '[downstream]\ncommand=["python", 2]\n',
        '[downstream]\ncommand=["python"]\n[downstream.env]\nA=3\n',
        '[downstream]\ncommand=["python"]\n[canaries]\ntokens=[""]\n',
        '[downstream]\ncommand=["python"]\n[canaries]\ntokens=["short"]\n',
        '[downstream]\ncommand=["python"]\n[[decoys]]\nname=""\ndescription="x"\n',
        '[downstream]\ncommand=["python"]\n[[decoys]]\nname="dup"\ndescription="x"\n[[decoys]]\nname="dup"\ndescription="y"\n',
        '[downstream]\ncommand=["python"]\n[[decoys]]\nname="bad/name"\ndescription="x"\n',
        '[downstream]\ncommand=["python"]\n[limits]\ncall_timeout_s=0\n',
        '[downstream]\ncommand=["python"]\n[limits]\ncall_timeout_s=601\n',
        '[gateway\nmode="monitor"',
    ],
)
def test_invalid_policy_inputs_raise_policy_error(tmp_path: Path, text: str) -> None:
    """Reject unknown keys, malformed values, and invalid TOML consistently."""
    with pytest.raises(PolicyError):
        load_policy(_write(tmp_path, text))


def test_decoy_cannot_duplicate_another_decoy_or_use_configured_name(tmp_path: Path) -> None:
    """Decoys must be unique, including against the built-in decoys."""
    for name in (next(iter(config.DECOY_TOOL_NAMES)), "other"):
        text = (
            '[downstream]\ncommand=["python"]\n'
            f'[[decoys]]\nname="{name}"\ndescription="one"\n'
            f'[[decoys]]\nname="{name}"\ndescription="two"\n'
        )
        with pytest.raises(PolicyError):
            load_policy(_write(tmp_path, text, f"{name}.toml"))


def test_oversized_policy_is_rejected(tmp_path: Path) -> None:
    """Policy files have a 256 KiB input cap."""
    path = _write(tmp_path, '[downstream]\ncommand=["python"]\n' + ("#x\n" * (256 * 1024 // 3 + 10)))
    with pytest.raises(PolicyError):
        load_policy(path)


def test_missing_policy_raises_policy_error(tmp_path: Path) -> None:
    """A missing path is reported as a policy error."""
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "missing.toml")


def test_error_messages_do_not_disclose_canaries_or_environment_values(tmp_path: Path) -> None:
    """Validation errors must not echo sensitive input values."""
    canary = "CANARY_SECRET_VALUE_123"
    env_value = "ENV_SECRET_VALUE_456"
    path = _write(
        tmp_path,
        f'[downstream]\ncommand=["python"]\n[downstream.env]\nKEY="{env_value}"\n'
        f'[canaries]\ntokens=["{canary}", "short"]\n',
    )
    with pytest.raises(PolicyError) as caught:
        load_policy(path)
    assert canary not in str(caught.value)
    assert env_value not in str(caught.value)


def test_load_policy_performs_no_process_or_shell_io(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Loading a policy reads the file without launching a process or shell."""
    path = _write(tmp_path, '[downstream]\ncommand=["python"]\n')

    def forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("process execution is forbidden during policy loading")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "call", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    assert load_policy(path).downstream_command == ["python"]


def test_load_policy_requires_root_key_and_audience_when_delegation_enabled(tmp_path: Path) -> None:
    """Enabled delegation sections fail closed in load_policy() without root key and audience."""
    priv_path = tmp_path / "root.key"
    pub_path = tmp_path / "root.pub"
    generate_ed25519_keypair(private_key_path=priv_path, public_key_path=pub_path)

    p_no_key = _write(
        tmp_path,
        '[downstream]\ncommand = ["python", "tools_server.py"]\n'
        '[delegation]\nenabled = true\naudience = "https://mcp.example.com/mcp"\n',
        "no_key.toml",
    )
    with pytest.raises(PolicyError, match="root_public_key_path"):
        load_policy(p_no_key)

    p_no_aud = _write(
        tmp_path,
        '[downstream]\ncommand = ["python", "tools_server.py"]\n'
        '[delegation]\nenabled = true\nroot_public_key_path = "root.pub"\n',
        "no_aud.toml",
    )
    with pytest.raises(PolicyError, match="audience"):
        load_policy(p_no_aud)

    p_req_disabled = _write(
        tmp_path,
        '[downstream]\ncommand = ["python", "tools_server.py"]\n'
        '[delegation]\nenabled = false\nrequired = true\n',
        "req_disabled.toml",
    )
    with pytest.raises(PolicyError, match="required"):
        load_policy(p_req_disabled)

    p_ok = _write(
        tmp_path,
        '[downstream]\ncommand = ["python", "tools_server.py"]\n'
        '[delegation]\nenabled = true\nrequired = true\nrequire_holder_proof = true\n'
        'root_public_key_path = "root.pub"\naudience = "https://mcp.example.com/mcp"\n'
        'revocations_path = "revocations.jsonl"\nmax_depth = 4\n',
        "ok.toml",
    )
    pol = load_policy(p_ok)
    assert pol.delegation.enabled is True
    assert pol.delegation.required is True
    assert pol.delegation.require_holder_proof is True
    assert pol.delegation.root_public_key_path == str(pub_path)
    assert pol.delegation.audience == "https://mcp.example.com/mcp"
    assert pol.delegation.revocations_path == str(tmp_path / "revocations.jsonl")
    assert pol.delegation.max_depth == 4
