"""Pure tests for gateway command-line parsing and validation output."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tripwire.cli import main, parse_args


def _policy(tmp_path: Path, command: str = '"python", "server.py"') -> Path:
    path = tmp_path / "policy.toml"
    path.write_text(
        f'''[downstream]
command = [{command}]
[downstream.env]
PRIVATE = "ENV_PRIVATE_123"
[canaries]
tokens = ["CANARY_PRIVATE_123"]
[egress]
allowed_domains = ["ok.example"]
[tools.send_email]
outbound = false
''',
        encoding="utf-8",
    )
    return path


def test_parse_args_supported_options_and_downstream_override(tmp_path: Path) -> None:
    policy = _policy(tmp_path)
    args = parse_args(["--policy", str(policy), "--mode", "monitor", "--no-ml", "--events", "events.jsonl", "--check", "--", "python", "other.py"])
    assert args.policy == str(policy)
    assert args.mode == "monitor"
    assert args.no_ml is True
    assert args.events == "events.jsonl"
    assert args.check is True
    assert args.downstream == ["python", "other.py"]


@pytest.mark.parametrize("argv", [["--bogus"], ["--mode", "unsafe"]])
def test_parse_args_unknown_or_invalid_flags_exit_two(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        parse_args(argv)
    assert caught.value.code == 2


def test_check_outputs_safe_json_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _policy(tmp_path)
    assert main(["--check", "--policy", str(path)]) == 0
    output = capsys.readouterr()
    summary = json.loads(output.out)
    assert {"mode", "ml_scope", "downstream", "decoys", "canaries", "egress", "tools"} <= summary.keys()
    assert summary["downstream"]["command"] == ["python", "server.py"]
    assert summary["downstream"]["env_keys"] == ["PRIVATE"]
    assert summary["canaries"] == 1
    assert "CANARY_PRIVATE_123" not in output.out
    assert "ENV_PRIVATE_123" not in output.out
    assert output.err == ""


def test_check_uses_cli_overrides(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _policy(tmp_path)
    assert main(["--check", "--policy", str(path), "--mode", "monitor", "--no-ml", "--events", "events.jsonl", "--", "python", "override.py"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["mode"] == "monitor"
    assert summary["ml_scope"] == "off"
    assert summary["downstream"]["command"] == ["python", "override.py"]


def test_missing_downstream_returns_two_with_stderr_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "policy.toml"
    path.write_text("[gateway]\nmode='enforce'\n", encoding="utf-8")
    assert main(["--check", "--policy", str(path)]) == 2
    captured = capsys.readouterr()
    assert captured.err
    assert captured.out == ""


def test_missing_policy_returns_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--check", "--policy", str(tmp_path / "absent.toml")]) == 2
    captured = capsys.readouterr()
    assert captured.err
    assert captured.out == ""


def test_invalid_policy_uses_generic_error_message(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "bad.toml"
    path.write_text('[downstream]\ncommand="private command"\n', encoding="utf-8")
    assert main(["--check", "--policy", str(path)]) == 2
    captured = capsys.readouterr()
    assert captured.err
    assert "private command" not in captured.err
    assert captured.out == ""
