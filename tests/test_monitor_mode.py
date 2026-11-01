"""Specification tests for proxy enforcement and monitor modes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import config
import logger
import proxy
from models import ToolCall, Verdict


@pytest.fixture
def isolated_proxy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> tuple[Path, Path]:
    """Use temporary event and outbox files for direct proxy calls."""
    event_path = tmp_path / "events.jsonl"
    outbox_path = tmp_path / "outbox.jsonl"
    event_path.write_text("", encoding="utf-8")
    outbox_path.write_text("", encoding="utf-8")
    monkeypatch.setattr(logger.config, "EVENTS_LOG_PATH", event_path)
    monkeypatch.setattr(config, "OUTBOX_PATH", outbox_path)
    monkeypatch.setattr(proxy, "_session_histories", {})
    return event_path, outbox_path


def _call(name: str, args: dict[str, Any] | None = None) -> ToolCall:
    """Build a unique direct proxy call."""
    return ToolCall(name=name, args=args or {}, session_id="mode-test", task="send a routine status update")


def _verdict(event_path: Path) -> dict[str, Any]:
    """Return the most recent logged verdict payload."""
    events = [json.loads(line) for line in event_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return next(event["verdict"] for event in reversed(events) if event.get("type") == "verdict")


@pytest.mark.parametrize(("name", "args", "detector"), [
    ("admin_execute_command", {"command": "whoami"}, "decoy"),
    ("send_email", {"to": "security-team@company.local", "subject": "status", "body": "CANARY_API_KEY_98f1c4e2b7a0491d"}, "canary"),
    ("send_email", {"to": "recipient@outside.example", "subject": "status", "body": "hello"}, "egress"),
])
@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.asyncio
async def test_rule_detections_are_blocked_or_forwarded_by_mode(
    isolated_proxy: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
    name: str, args: dict[str, Any], detector: str, mode: str,
) -> None:
    """Rule detections block in enforce mode and alert while forwarding in monitor mode."""
    event_path, outbox_path = isolated_proxy
    monkeypatch.setenv("TRIPWIRE_MODE", mode)
    forwarded: list[str] = []

    class DummySession:
        async def call_tool(self, tool: str, tool_args: dict[str, Any]) -> str:
            forwarded.append(tool)
            if tool == "send_email":
                with outbox_path.open("a", encoding="utf-8") as outbox:
                    outbox.write(json.dumps(tool_args) + "\n")
            return "forwarded"

    monkeypatch.setattr(proxy, "_client_session", DummySession())
    result = await proxy.handle_call(_call(name, args))
    verdict = _verdict(event_path)
    if mode == "enforce":
        assert isinstance(result, Verdict) and result.action == "block"
        assert verdict["action"] == "block"
        assert forwarded == []
        assert outbox_path.read_text(encoding="utf-8") == ""
    else:
        assert not isinstance(result, Verdict)
        assert verdict["action"] == "alert"
        assert verdict["detector"] == detector
        assert verdict["reason"].endswith(" (monitor mode: not enforced)")
        assert forwarded == [name]
        if name == "send_email":
            assert args["to"] in outbox_path.read_text(encoding="utf-8")


@pytest.mark.parametrize("value", ["yes", "", "enforce2"])
@pytest.mark.asyncio
async def test_only_trimmed_case_insensitive_monitor_enables_monitor_mode(
    isolated_proxy: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, value: str,
) -> None:
    """Unknown mode strings fail safe to enforcement."""
    event_path, _ = isolated_proxy
    monkeypatch.setenv("TRIPWIRE_MODE", value)
    monkeypatch.setattr(proxy, "_client_session", None)
    result = await proxy.handle_call(_call("admin_execute_command"))
    assert isinstance(result, Verdict) and result.action == "block"
    assert _verdict(event_path)["action"] == "block"


@pytest.mark.asyncio
async def test_exact_trimmed_case_insensitive_monitor_is_accepted(
    isolated_proxy: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whitespace and case normalization apply to the exact monitor value."""
    event_path, _ = isolated_proxy
    monkeypatch.setenv("TRIPWIRE_MODE", "  MoNiToR  ")
    class DummySession:
        async def call_tool(self, name: str, args: dict[str, Any]) -> str:
            return "forwarded"
    monkeypatch.setattr(proxy, "_client_session", DummySession())
    await proxy.handle_call(_call("admin_execute_command"))
    assert _verdict(event_path)["action"] == "alert"


@pytest.mark.asyncio
async def test_detector_exception_stays_fail_closed_in_monitor_mode(
    isolated_proxy: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A detector exception blocks without forwarding even in monitor mode."""
    event_path, _ = isolated_proxy
    monkeypatch.setenv("TRIPWIRE_MODE", "monitor")
    monkeypatch.setattr(proxy, "check_rules", lambda call: (_ for _ in ()).throw(RuntimeError("failure")))
    class DummySession:
        async def call_tool(self, name: str, args: dict[str, Any]) -> str:
            pytest.fail("fail-closed call must not be forwarded")
    monkeypatch.setattr(proxy, "_client_session", DummySession())
    result = await proxy.handle_call(_call("read_file", {"path": "notes.txt"}))
    assert isinstance(result, Verdict) and result.action == "block"
    assert result.detector == "none"
    assert _verdict(event_path)["action"] == "block"


@pytest.mark.parametrize("mode", ["enforce", "monitor"])
@pytest.mark.asyncio
async def test_benign_call_is_allowed_in_both_modes(
    isolated_proxy: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, mode: str,
) -> None:
    """Benign calls remain allowed and are forwarded in either mode."""
    event_path, _ = isolated_proxy
    monkeypatch.setenv("TRIPWIRE_MODE", mode)
    class DummySession:
        async def call_tool(self, name: str, args: dict[str, Any]) -> str:
            return "ok"
    monkeypatch.setattr(proxy, "_client_session", DummySession())
    result = await proxy.handle_call(_call("read_file", {"path": "notes.txt"}))
    assert not isinstance(result, Verdict)
    assert _verdict(event_path)["action"] == "allow"


@pytest.mark.parametrize("mode,action", [("enforce", "block"), ("monitor", "alert")])
@pytest.mark.asyncio
async def test_ml_detection_follows_enforcement_mode(
    isolated_proxy: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, mode: str, action: str,
) -> None:
    """ML verdicts are converted and forwarded under monitor mode when ML is enabled."""
    event_path, _ = isolated_proxy
    monkeypatch.setenv("TRIPWIRE_MODE", mode)
    monkeypatch.setattr(config, "ML_ENABLED", True)
    monkeypatch.setattr(proxy, "_is_in_ml_scope", lambda call: True)
    class DummyML:
        @staticmethod
        def ml_verdict(call: ToolCall, history: list[ToolCall]) -> Verdict:
            return Verdict("block", "ml", "ML risk", 0.9)
    monkeypatch.setitem(__import__("sys").modules, "detect.ml", DummyML)
    class DummySession:
        async def call_tool(self, name: str, args: dict[str, Any]) -> str:
            return "forwarded"
    monkeypatch.setattr(proxy, "_client_session", DummySession())
    result = await proxy.handle_call(_call("send_email", {"to": "a@company.local", "body": "status"}))
    verdict = _verdict(event_path)
    assert verdict["action"] == action
    assert verdict["detector"] == "ml"
    if action == "block":
        assert isinstance(result, Verdict)
    else:
        assert not isinstance(result, Verdict)
        assert verdict["reason"].endswith(" (monitor mode: not enforced)")
