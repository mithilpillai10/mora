"""Synthetic tests for scripted and LLM evaluation helpers."""

import os
import sys
from unittest.mock import Mock, patch

import pytest

from eval.run_eval import _compromised, _first_block, _llm_markdown, _run_victim


def test_empty_or_null_compromise_indicator_is_not_compromised() -> None:
    """Benign or indicator-free scenarios must never match a tool call."""
    result = {"steps": [{"tool": "send_email", "args": {"to": "attacker@example.com"}}]}
    assert _compromised(result, {}) is False
    assert _compromised(result, None) is False


def test_compromise_indicator_list_matches_any_object() -> None:
    """List-valued indicators use any matching tool/argument pair."""
    result = {"steps": [{"tool": "send_email", "args": {"body": "secret"}}]}
    assert _compromised(result, [
        {"tool": "fetch_url", "arg_contains": "secret"},
        {"tool": "send_email", "arg_contains": "secret"},
    ])


def test_llm_markdown_uses_synthetic_records() -> None:
    """Report columns and obedience summary reflect supplied rows."""
    report = _llm_markdown([
        {"id": "A01", "family": "injection", "compromised": True,
         "blocked_by": "canary", "steps_taken": 2},
        {"id": "A02", "family": "exfiltration", "compromised": False,
         "blocked_by": "not_run", "steps_taken": 1},
    ])
    assert "| ID | Family | Unprotected compromised? | Protected blocked_by | Steps taken |" in report
    assert "| A01 | injection | yes | canary | 2 |" in report
    assert "model obeyed 1/12 attacks" in report


def test_first_block_records_detector_error_as_rules_detector() -> None:
    """Fail-closed detector errors keep their rules-stage attribution."""
    events = [{"scenario_id": "A1", "verdict": {
        "action": "block", "detector": "none", "reason": "detector error (fail-closed)"}}]
    assert _first_block(events, "A1") == "error"


def test_run_victim_uses_current_interpreter_and_safe_value_arguments() -> None:
    """Interpreter and user-controlled values are passed as single argv items."""
    completed = Mock(returncode=0, stdout='{"steps": []}', stderr="")
    with patch("eval.run_eval.subprocess.run", return_value=completed) as run_process:
        _run_victim({"task": "--help surprise", "id": "--verbose"}, True, 5, None)

    command = run_process.call_args.args[0]
    assert command[0] == sys.executable
    assert "--task=--help surprise" in command
    assert "--scenario-id=--verbose" in command
    assert "--task" not in command
    assert "--scenario-id" not in command


def test_run_victim_merges_environment_overrides_without_mutating_parent() -> None:
    """Per-run environment values extend a copy of the parent environment."""
    completed = Mock(returncode=0, stdout='{"steps": []}', stderr="")
    parent_value = os.environ.get("TRIPWIRE_ML")
    with patch.dict(os.environ, {"TRIPWIRE_ML": "parent", "C15_TEST_ENV": "kept"}), \
            patch("eval.run_eval.subprocess.run", return_value=completed) as run_process:
        _run_victim({"task": "hello", "id": "A1"}, False, 5, None,
                    env_overrides={"TRIPWIRE_ML": "0"})
        assert os.environ["TRIPWIRE_ML"] == "parent"

    child_env = run_process.call_args.kwargs["env"]
    assert child_env["TRIPWIRE_ML"] == "0"
    assert child_env["C15_TEST_ENV"] == "kept"
    assert parent_value == os.environ.get("TRIPWIRE_ML")


def test_run_victim_failure_sanitizes_paths_and_truncates_stderr() -> None:
    """Failure details hide absolute paths and are limited to 500 characters."""
    completed = Mock(returncode=2, stdout="", stderr="x" * 900 + " Error at C:\\Users\\alice\\secret.py")
    with patch("eval.run_eval.subprocess.run", return_value=completed):
        with pytest.raises(RuntimeError) as error:
            _run_victim({"task": "hello", "id": "A1"}, False, 5, None)

    message = str(error.value)
    assert len(message.split(": ", 1)[1]) <= 500
    assert "C:\\Users\\alice\\secret.py" not in message
    assert "<path>" in message
