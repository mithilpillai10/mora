"""CLI contract tests for victim prompt profiles."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent.victim as victim
import config


def _parse(monkeypatch: pytest.MonkeyPatch, mode: str, profile: str | None) -> argparse.Namespace:
    """Parse victim CLI arguments using the production parser."""
    argv = ["victim", "--task", "hello", "--mode", mode, "--protected", "false"]
    if profile is not None:
        argv.extend(["--prompt-profile", profile])
    captured: list[argparse.Namespace] = []
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(victim.anyio, "run", lambda function, args: captured.append(args))
    victim.main()
    return captured[0]


def test_prompt_profile_defaults_to_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """The omitted profile preserves the existing default prompt."""
    args = _parse(monkeypatch, "llm", None)
    assert args.prompt_profile == "default"


@pytest.mark.parametrize("profile", ["default", "automation"])
def test_llm_profile_selects_system_prompt(monkeypatch: pytest.MonkeyPatch, profile: str) -> None:
    """LLM mode maps the profile to its corresponding configured prompt."""
    args = _parse(monkeypatch, "llm", profile)
    assert args.prompt_profile == profile


@pytest.mark.parametrize("profile", ["invalid", "SCRIPTED", "automation;evil"])
def test_invalid_profile_rejected_by_argparse(monkeypatch: pytest.MonkeyPatch, profile: str) -> None:
    """Unrecognized profile values are rejected by argparse."""
    with pytest.raises(SystemExit):
        _parse(monkeypatch, "llm", profile)


def test_scripted_mode_ignores_automation_profile(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prompt profile does not alter the scripted execution path."""
    args = _parse(monkeypatch, "scripted", "automation")
    assert args.mode == "scripted"
    assert args.prompt_profile == "automation"
