"""Synthetic subprocess tests for agent mode and profile propagation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config
from eval.run_eval import _run_victim


@pytest.mark.parametrize("mode,profile", [("scripted", "default"), ("llm", "default"),
                                           ("llm", "automation")])
def test_run_victim_builds_mode_profile_argv_and_merges_model_env(
    mode: str, profile: str,
) -> None:
    """The child receives explicit mode/profile and inherited plus supplied environment."""
    completed = Mock(returncode=0, stdout=json.dumps({"steps": []}), stderr="")
    with patch.dict(os.environ, {"C23_KEEP": "yes"}), patch(
        "eval.run_eval.subprocess.run", return_value=completed,
    ) as run_process:
        _run_victim({"task": "hello", "id": "A1"}, True, 5, None,
                    agent_mode=mode, prompt_profile=profile,
                    env_overrides={"OLLAMA_MODEL": "model:test"})
    argv = run_process.call_args.args[0]
    assert f"--mode={mode}" in argv
    assert f"--prompt-profile={profile}" in argv
    assert run_process.call_args.kwargs["env"]["OLLAMA_MODEL"] == "model:test"
    assert run_process.call_args.kwargs["env"]["C23_KEEP"] == "yes"
    assert argv[0] == sys.executable


def test_timeout_kills_child_process_tree_and_raises_generic_error() -> None:
    """A subprocess timeout invokes tree termination and hides process details."""
    child = Mock()
    child.pid = 321
    with patch("eval.run_eval.subprocess.Popen") as popen, patch(
        "eval.run_eval._kill_process_tree", create=True,
    ) as kill_tree:
        popen.return_value = child
        child.communicate.side_effect = subprocess.TimeoutExpired(cmd="secret", timeout=1)
        with pytest.raises(RuntimeError, match="victim timed out") as error:
            _run_victim({"task": "hello", "id": "A1"}, False, 1, None)
    kill_tree.assert_called_once_with(child.pid)
    assert "secret" not in str(error.value)
