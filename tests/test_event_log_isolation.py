"""Regression checks ensuring pytest never pollutes the repository's live logs/events.jsonl."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

import config
import logger

REPO_ROOT = Path(__file__).resolve().parents[1]
LIVE_EVENTS = REPO_ROOT / "logs" / "events.jsonl"
LIVE_CHAIN = REPO_ROOT / "logs" / "events.jsonl.chain.jsonl"


def _file_stat(path: Path) -> tuple[bool, int | None, int | None]:
    if not path.exists():
        return (False, None, None)
    st = path.stat()
    return (True, st.st_mtime_ns, st.st_size)


def test_pytest_isolates_event_log_paths_and_leaves_live_ledger_untouched(tmp_path: Path) -> None:
    """In-process emits and subprocesses must never write to repo logs/events.jsonl."""
    before_events = _file_stat(LIVE_EVENTS)
    before_chain = _file_stat(LIVE_CHAIN)

    assert config.EVENTS_LOG_PATH != LIVE_EVENTS
    assert config.API_EVENTS_PATH != LIVE_EVENTS
    assert Path(os.environ["EVENTS_LOG_PATH"]) == config.EVENTS_LOG_PATH
    assert Path(os.environ["API_EVENTS_PATH"]) == config.API_EVENTS_PATH

    logger.emit({"type": "task_start", "session_id": "isolation-check", "task": "check"})
    assert config.EVENTS_LOG_PATH.is_file()

    # Subprocesses inheriting os.environ must resolve config.EVENTS_LOG_PATH to the isolated temp path.
    import json

    completed = subprocess.run(
        [
            sys.executable,
            "-c",
            "import config, json; print(json.dumps({'events': str(config.EVENTS_LOG_PATH), 'api': str(config.API_EVENTS_PATH)}))",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    resolved = json.loads(completed.stdout)
    assert Path(resolved["events"]) == config.EVENTS_LOG_PATH
    assert Path(resolved["api"]) == config.API_EVENTS_PATH

    assert _file_stat(LIVE_EVENTS) == before_events
    assert _file_stat(LIVE_CHAIN) == before_chain
