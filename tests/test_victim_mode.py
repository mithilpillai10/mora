"""Tests that enforcement mode reaches the victim's proxy environment."""

from __future__ import annotations

from unittest.mock import Mock, patch

from eval.run_eval import _run_victim


def test_run_victim_passes_tripwire_mode_to_child_environment() -> None:
    """The requested proxy mode is included in child env without mutating parent env."""
    completed = Mock(returncode=0, stdout='{"steps": []}', stderr="")
    with patch("eval.run_eval.subprocess.run", return_value=completed) as run_process:
        _run_victim(
            {"task": "hello", "id": "A1"}, False, 5, None,
            env_overrides={"TRIPWIRE_MODE": "monitor"},
        )
    assert run_process.call_args.kwargs["env"]["TRIPWIRE_MODE"] == "monitor"
