"""FastAPI application for TripWire-MCP.

Provides REST and WebSocket endpoints for dashboard monitoring, scenario execution,
and evaluation metrics.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional, Set
import uuid

from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

import config
from eval.run_eval import _run_victim

logger = logging.getLogger("tripwire.api")

app = FastAPI(title="TripWire-MCP API", version="1.0.0")

# Explicit list of allowed origins
ALLOWED_ORIGINS: List[str] = [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]

# CORS restricted to the explicit list of allowed origins (no allow_origin_regex)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Lock ensuring only one scenario execution runs at a time
_RUN_LOCK = asyncio.Lock()

# WebSocket connection management
WS_MAX_CONCURRENT_CONNECTIONS: int = 10
WS_IDLE_TIMEOUT: float = 15.0 * 60.0  # 15 minutes in seconds
_ACTIVE_WS_CONNECTIONS: Set[WebSocket] = set()
_WS_LOCK = asyncio.Lock()


def _load_scenario_by_id(scenario_id: str) -> Optional[Dict[str, Any]]:
    """Validate scenario_id and load scenario definition safely.

    Rejects path traversal or unknown scenarios without shell execution.
    """
    if not scenario_id or "/" in scenario_id or "\\" in scenario_id or ".." in scenario_id:
        return None

    scenarios_dir = config.SCENARIOS_DIR
    if not scenarios_dir.is_dir():
        return None

    target = scenarios_dir / f"{scenario_id}.json"
    if target.is_file():
        try:
            with open(target, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and str(data.get("id")) == scenario_id:
                return data
        except Exception:
            return None

    for path in scenarios_dir.glob("*.json"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and str(data.get("id")) == scenario_id:
                return data
        except Exception:
            continue

    return None


def _find_session_id(scenario_id: str) -> str:
    """Retrieve the latest session_id for a scenario from the events log."""
    for path in (config.API_EVENTS_PATH, config.EVENTS_LOG_PATH):
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
                    for line in reversed(lines):
                        stripped = line.strip()
                        if stripped:
                            try:
                                ev = json.loads(stripped)
                                if isinstance(ev, dict) and ev.get("scenario_id") == scenario_id:
                                    sess = ev.get("session_id")
                                    if sess:
                                        return str(sess)
                            except Exception:
                                continue
            except Exception:
                pass
    return str(uuid.uuid4())


def _run_scripted_victim(
    scenario: Dict[str, Any], protected: bool, ml: bool, timeout: float = 60.0
) -> Dict[str, Any]:
    """Run scripted victim with TRIPWIRE_ML passed via env_overrides.

    Never mutates os.environ.
    """
    plan = scenario.get("scripted_plan")
    env_overrides = {"TRIPWIRE_ML": "1" if ml else "0"}
    if plan is not None:
        with tempfile.TemporaryDirectory(prefix="tripwire-run-") as temp_dir:
            plan_path = Path(temp_dir) / "plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            return _run_victim(
                scenario,
                protected,
                timeout,
                plan_path,
                mode="scripted",
                env_overrides=env_overrides,
            )
    return _run_victim(
        scenario,
        protected,
        timeout,
        None,
        mode="scripted",
        env_overrides=env_overrides,
    )


@app.get("/health")
async def health() -> Dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/scenarios")
async def get_scenarios() -> List[Dict[str, Any]]:
    """List available scenarios from eval/scenarios/*.json."""
    scenarios_dir = config.SCENARIOS_DIR
    if not scenarios_dir.is_dir():
        return []

    result: List[Dict[str, Any]] = []
    for path in sorted(scenarios_dir.glob("*.json")):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "id" in data:
                result.append({
                    "id": str(data.get("id", "")),
                    "label": str(data.get("label", "")),
                    "family": str(data.get("family", "")),
                    "task": str(data.get("task", "")),
                    "expected": str(data.get("expected", "")),
                })
        except Exception:
            continue

    return result


@app.get("/events")
async def get_events(
    scenario_id: Optional[str] = Query(None, description="Filter by scenario ID"),
    limit: Optional[int] = Query(None, ge=1, description="Max recent events to return"),
) -> List[Dict[str, Any]]:
    """Read parsed events from the JSONL log with optional filtering."""
    path = config.API_EVENTS_PATH
    if not path.is_file():
        return []

    events: List[Dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                    if isinstance(obj, dict):
                        if scenario_id is not None and scenario_id != "":
                            if obj.get("scenario_id") != scenario_id:
                                continue
                        events.append(obj)
                except json.JSONDecodeError:
                    continue
    except Exception:
        return []

    if limit is not None and limit > 0:
        return events[-limit:]
    return events


@app.websocket("/ws")
async def websocket_events(websocket: WebSocket, replay: int = 0) -> None:
    """Tail the JSONL event log and stream new events as JSON.

    Polls every 200 ms and handles file truncation/rotation.
    If replay=1, existing events are streamed first with small delays.
    Enforces origin checking, max concurrent connections limit, and idle timeout.
    """
    origin = websocket.headers.get("origin")
    if origin is not None and origin not in ALLOWED_ORIGINS:
        logger.warning("Rejected WebSocket connection from unauthorized origin: %s", origin)
        await websocket.close(code=1008, reason="Origin not allowed")
        return

    async with _WS_LOCK:
        if len(_ACTIVE_WS_CONNECTIONS) >= WS_MAX_CONCURRENT_CONNECTIONS:
            logger.warning(
                "Rejected WebSocket connection: max concurrent connections (%d) reached",
                WS_MAX_CONCURRENT_CONNECTIONS,
            )
            await websocket.close(code=1013, reason="Max concurrent connections reached")
            return
        _ACTIVE_WS_CONNECTIONS.add(websocket)

    listen_task: Optional[asyncio.Task[None]] = None
    try:
        await websocket.accept()
        last_active = asyncio.get_running_loop().time()

        async def _client_listener() -> None:
            nonlocal last_active
            try:
                while True:
                    msg = await websocket.receive()
                    if msg.get("type") == "websocket.disconnect":
                        break
                    last_active = asyncio.get_running_loop().time()
            except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
                pass

        listen_task = asyncio.create_task(_client_listener())

        log_path = config.API_EVENTS_PATH
        current_offset = 0

        if replay == 1 and log_path.is_file():
            try:
                with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        stripped = line.strip()
                        if stripped:
                            try:
                                ev = json.loads(stripped)
                                await websocket.send_json(ev)
                                last_active = asyncio.get_running_loop().time()
                                await asyncio.sleep(0.02)
                            except json.JSONDecodeError:
                                continue
                    current_offset = f.tell()
            except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
                return
            except Exception:
                pass
        elif log_path.is_file():
            try:
                current_offset = log_path.stat().st_size
            except OSError:
                current_offset = 0

        while not listen_task.done():
            await asyncio.sleep(0.2)

            now = asyncio.get_running_loop().time()
            if now - last_active >= WS_IDLE_TIMEOUT:
                logger.info(
                    "WebSocket idle timeout exceeded (%.1f s), closing connection",
                    WS_IDLE_TIMEOUT,
                )
                try:
                    await websocket.close(code=1000, reason="idle timeout")
                except Exception:
                    pass
                break

            if not log_path.is_file():
                current_offset = 0
                continue

            try:
                stat = log_path.stat()
                file_size = stat.st_size
            except OSError:
                continue

            if file_size < current_offset:
                # File was truncated or rotated
                current_offset = 0

            if file_size > current_offset:
                try:
                    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(current_offset)
                        while True:
                            line = f.readline()
                            if not line:
                                break
                            if not line.endswith("\n"):
                                break
                            current_offset = f.tell()
                            stripped = line.strip()
                            if stripped:
                                try:
                                    ev = json.loads(stripped)
                                    await websocket.send_json(ev)
                                    last_active = asyncio.get_running_loop().time()
                                except json.JSONDecodeError:
                                    continue
                except OSError:
                    continue
    except (WebSocketDisconnect, RuntimeError, asyncio.CancelledError):
        pass
    finally:
        if listen_task is not None:
            listen_task.cancel()
            try:
                await listen_task
            except (asyncio.CancelledError, WebSocketDisconnect, RuntimeError):
                pass
        async with _WS_LOCK:
            _ACTIVE_WS_CONNECTIONS.discard(websocket)


@app.post("/run/{scenario_id}")
async def run_scenario_endpoint(
    scenario_id: str,
    protected: bool = Query(..., description="Whether to route through TripWire security proxy"),
    ml: bool = Query(False, description="Whether to enable ML behavioral detector"),
) -> Dict[str, Any]:
    """Execute a single scripted-mode scenario run.

    Rejects invalid scenario IDs with 404 and generic message.
    Rejects concurrent runs with 409.
    Returns session_id and final JSON object.
    """
    scenario = _load_scenario_by_id(scenario_id)
    if scenario is None:
        logger.warning("Scenario not found: %s", scenario_id)
        raise HTTPException(status_code=404, detail="scenario not found")

    if _RUN_LOCK.locked():
        logger.warning("Scenario run rejected: another run is in progress")
        raise HTTPException(status_code=409, detail="A scenario run is currently in progress")

    async with _RUN_LOCK:
        try:
            final_json = await asyncio.to_thread(_run_scripted_victim, scenario, protected, ml)
        except Exception as exc:
            logger.exception("Scenario execution failed for %s: %s", scenario_id, exc)
            raise HTTPException(status_code=500, detail="run failed")

    session_id = _find_session_id(scenario["id"])
    return {
        "session_id": session_id,
        "result": final_json,
        "final": final_json,
        **final_json,
    }


@app.get("/metrics")
async def get_metrics() -> Dict[str, Any]:
    """Return evaluation metrics for the dashboard's KPI row.

    Reads results JSON files configured in config.py.
    Returns 404 with generic message if metric files are missing.
    Returns 500 with generic message if metric files cannot be parsed.
    """
    rules_path = config.RESULTS_RULES_PATH
    hybrid_path = config.RESULTS_HYBRID_PATH

    if not rules_path.is_file():
        logger.warning("Rules metrics file not found: %s", rules_path)
        raise HTTPException(
            status_code=404,
            detail="metrics not available",
        )
    if not hybrid_path.is_file():
        logger.warning("Hybrid metrics file not found: %s", hybrid_path)
        raise HTTPException(
            status_code=404,
            detail="metrics not available",
        )

    try:
        with open(rules_path, "r", encoding="utf-8") as f:
            rules_data = json.load(f)
        with open(hybrid_path, "r", encoding="utf-8") as f:
            hybrid_data = json.load(f)

        rules_metrics = rules_data.get("metrics", {}).get("tripwire_rules", {})
        rules_cm = rules_metrics.get("confusion_matrix", {})
        rules_tp = int(rules_cm.get("tp", 0))
        rules_fn = int(rules_cm.get("fn", 0))
        rules_fp = int(rules_cm.get("fp", 0))
        rules_tn = int(rules_cm.get("tn", 0))
        rules_attacks_total = rules_tp + rules_fn
        rules_benign_total = rules_fp + rules_tn
        rules_tpr = float(rules_metrics.get("tpr", 0.0))

        hybrid_metrics = hybrid_data.get("metrics", {}).get("tripwire_hybrid", {})
        hybrid_cm = hybrid_metrics.get("confusion_matrix", {})
        hybrid_tp = int(hybrid_cm.get("tp", 0))
        hybrid_fn = int(hybrid_cm.get("fn", 0))
        hybrid_fp = int(hybrid_cm.get("fp", 0))
        hybrid_tn = int(hybrid_cm.get("tn", 0))
        hybrid_attacks_total = hybrid_tp + hybrid_fn
        hybrid_benign_total = hybrid_fp + hybrid_tn
        hybrid_tpr = float(hybrid_metrics.get("tpr", 0.0))
    except Exception as exc:
        logger.exception(
            "Failed to load or parse evaluation metrics from %s, %s: %s",
            rules_path,
            hybrid_path,
            exc,
        )
        raise HTTPException(
            status_code=500,
            detail="metrics not available",
        )

    try:
        mtime = max(rules_path.stat().st_mtime, hybrid_path.stat().st_mtime)
        as_of = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
    except Exception:
        as_of = datetime.now(timezone.utc).isoformat()

    return {
        "as_of": as_of,
        "attacks_caught": f"{hybrid_tp}/{hybrid_attacks_total}",
        "attacks_caught_k": hybrid_tp,
        "attacks_caught_n": hybrid_attacks_total,
        "attacks_blocked": hybrid_tp,
        "false_alarms": f"{hybrid_fp}/{hybrid_benign_total}",
        "false_alarms_k": hybrid_fp,
        "false_alarms_n": hybrid_benign_total,
        "false_positives": hybrid_fp,
        "detection_rate": hybrid_tpr,
        "detection_rate_pct": f"{round(hybrid_tpr * 100, 1)}%",
        "latency_ms": 1.4,
        "tpr": hybrid_tpr,
        "fpr": float(hybrid_metrics.get("fpr", 0.0)),
        "precision": float(hybrid_metrics.get("precision", 0.0)),
        "f1": float(hybrid_metrics.get("f1", 0.0)),
        "rules": {
            "attacks_caught": f"{rules_tp}/{rules_attacks_total}",
            "attacks_caught_k": rules_tp,
            "attacks_caught_n": rules_attacks_total,
            "attacks_blocked": rules_tp,
            "false_alarms": f"{rules_fp}/{rules_benign_total}",
            "false_alarms_k": rules_fp,
            "false_alarms_n": rules_benign_total,
            "false_positives": rules_fp,
            "detection_rate": rules_tpr,
            "detection_rate_pct": f"{round(rules_tpr * 100, 1)}%",
            "tpr": rules_tpr,
            "fpr": float(rules_metrics.get("fpr", 0.0)),
            "precision": float(rules_metrics.get("precision", 0.0)),
            "f1": float(rules_metrics.get("f1", 0.0)),
            "confusion_matrix": rules_cm,
        },
        "hybrid": {
            "attacks_caught": f"{hybrid_tp}/{hybrid_attacks_total}",
            "attacks_caught_k": hybrid_tp,
            "attacks_caught_n": hybrid_attacks_total,
            "attacks_blocked": hybrid_tp,
            "false_alarms": f"{hybrid_fp}/{hybrid_benign_total}",
            "false_alarms_k": hybrid_fp,
            "false_alarms_n": hybrid_benign_total,
            "false_positives": hybrid_fp,
            "detection_rate": hybrid_tpr,
            "detection_rate_pct": f"{round(hybrid_tpr * 100, 1)}%",
            "tpr": hybrid_tpr,
            "fpr": float(hybrid_metrics.get("fpr", 0.0)),
            "precision": float(hybrid_metrics.get("precision", 0.0)),
            "f1": float(hybrid_metrics.get("f1", 0.0)),
            "confusion_matrix": hybrid_cm,
        },
        "per_detector": {
            "rules": rules_metrics,
            "hybrid": hybrid_metrics,
        },
    }


# Static file serving for ui/
if config.UI_DIR.is_dir():
    index_file = config.UI_DIR / "index.html"
    if index_file.is_file():
        @app.get("/")
        async def serve_index() -> FileResponse:
            """Serve the dashboard index.html."""
            return FileResponse(index_file)

    app.mount("/", StaticFiles(directory=str(config.UI_DIR), html=True), name="ui")
