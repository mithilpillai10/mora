"""Shared pytest fixtures for isolating test side effects from repository logs."""

from __future__ import annotations

from pathlib import Path

import pytest

import config


@pytest.fixture(autouse=True)
def _isolate_event_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Redirect default event log paths to per-test temp files (in-process and subprocesses)."""
    isolated_events = tmp_path / "pytest-events.jsonl"
    monkeypatch.setattr(config, "EVENTS_LOG_PATH", isolated_events)
    monkeypatch.setattr(config, "API_EVENTS_PATH", isolated_events)
    monkeypatch.setenv("EVENTS_LOG_PATH", str(isolated_events))
    monkeypatch.setenv("API_EVENTS_PATH", str(isolated_events))
