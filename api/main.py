"""FastAPI application for TripWire-MCP.

Provides REST and WebSocket endpoints for dashboard monitoring, scenario execution,
and evaluation metrics.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, List, Optional, Set
import uuid

import numpy as np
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
                scen_id = str(data.get("id", ""))
                family = str(data.get("family", ""))
                split = "blind" if family == "blind" else "dev"
                known_lim = config.KNOWN_LIMITATIONS.get(scen_id)

                result.append({
                    "id": scen_id,
                    "label": str(data.get("label", "")),
                    "family": family,
                    "task": str(data.get("task", "")),
                    "expected": str(data.get("expected", "")),
                    "split": split,
                    "known_limitation": known_lim,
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


def _extract_decision_latencies(path: Path) -> Optional[List[float]]:
    """Extract decision latencies in ms from a saved event log.

    For each protected session, pairs each tool_call event with its verdict
    event (same session_id and tool, FIFO) and takes the timestamp difference in ms.
    Returns None if the file is missing or inaccessible.
    """
    if not path.is_file():
        return None

    # Identify protected sessions
    protected_sessions: Set[str] = set()
    unprotected_sessions: Set[str] = set()

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    ev = json.loads(stripped)
                except Exception:
                    continue
                if not isinstance(ev, dict):
                    continue
                sess = ev.get("session_id")
                if not sess:
                    continue
                p = ev.get("protected")
                if p is True:
                    protected_sessions.add(sess)
                elif p is False:
                    unprotected_sessions.add(sess)
    except Exception as exc:
        logger.warning("Failed reading event log for protected sessions %s: %s", path, exc)
        return None

    valid_protected = protected_sessions - unprotected_sessions
    if not valid_protected:
        return []

    # FIFO pairing of tool_call and verdict per (session_id, tool)
    pending_tool_calls: Dict[tuple[str, str], deque[datetime]] = defaultdict(deque)
    latencies: List[float] = []

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    ev = json.loads(stripped)
                except Exception:
                    continue
                if not isinstance(ev, dict):
                    continue
                sess = ev.get("session_id")
                if sess not in valid_protected:
                    continue
                tool = ev.get("tool")
                ev_type = ev.get("type")
                ts_str = ev.get("ts")
                if not tool or not ev_type or not ts_str:
                    continue
                try:
                    ts = datetime.fromisoformat(ts_str)
                except (ValueError, TypeError):
                    continue

                pair_key = (str(sess), str(tool))
                if ev_type == "tool_call":
                    pending_tool_calls[pair_key].append(ts)
                elif ev_type == "verdict":
                    if pending_tool_calls[pair_key]:
                        call_ts = pending_tool_calls[pair_key].popleft()
                        diff_ms = (ts - call_ts).total_seconds() * 1000.0
                        if diff_ms >= 0:
                            latencies.append(diff_ms)
    except Exception as exc:
        logger.warning("Failed parsing event log for latencies %s: %s", path, exc)
        return None

    return latencies


def _compute_decision_latencies(
    rules_path: Optional[Path] = None,
    hybrid_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compute real decision latency stats from saved event logs.

    Returns rules_median, hybrid_median, hybrid_p95, n, note.
    Returns null for metrics whose source file is missing.
    """
    r_path = rules_path if rules_path is not None else config.RULES_EVENTS_PATH
    h_path = hybrid_path if hybrid_path is not None else config.HYBRID_EVENTS_PATH

    rules_latencies = _extract_decision_latencies(r_path)
    hybrid_latencies = _extract_decision_latencies(h_path)

    rules_median: Optional[float] = None
    if rules_latencies is not None and len(rules_latencies) > 0:
        rules_median = round(float(np.median(rules_latencies)), 2)

    hybrid_median: Optional[float] = None
    hybrid_p95: Optional[float] = None
    if hybrid_latencies is not None and len(hybrid_latencies) > 0:
        hybrid_median = round(float(np.median(hybrid_latencies)), 2)
        hybrid_p95 = round(float(np.percentile(hybrid_latencies, 95)), 2)

    n: Optional[int] = None
    if hybrid_latencies is not None and len(hybrid_latencies) > 0:
        n = len(hybrid_latencies)
    elif rules_latencies is not None and len(rules_latencies) > 0:
        n = len(rules_latencies)

    return {
        "rules_median": rules_median,
        "hybrid_median": hybrid_median,
        "hybrid_p95": hybrid_p95,
        "n": n,
        "note": "proxy decision time only; excludes tool execution and transport",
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

    decision_latency = _compute_decision_latencies()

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
        "decision_latency_ms": decision_latency,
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


def _build_results(
    rules_path: Optional[Path] = None,
    hybrid_path: Optional[Path] = None,
    scenarios_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build evaluation results contract from saved result files and scenario definitions.

    Rejects missing files with 404 and corrupt files with 500.
    Never hardcodes metrics numbers.
    """
    r_path = rules_path if rules_path is not None else config.RESULTS_RULES_PATH
    h_path = hybrid_path if hybrid_path is not None else config.RESULTS_HYBRID_PATH
    s_dir = scenarios_dir if scenarios_dir is not None else config.SCENARIOS_DIR

    if not r_path.is_file():
        logger.warning("Rules results file not found: %s", r_path)
        raise HTTPException(status_code=404, detail="results not available")

    if not h_path.is_file():
        logger.warning("Hybrid results file not found: %s", h_path)
        raise HTTPException(status_code=404, detail="results not available")

    if not s_dir.is_dir():
        logger.warning("Scenarios directory not found: %s", s_dir)
        raise HTTPException(status_code=404, detail="results not available")

    try:
        with open(r_path, "r", encoding="utf-8") as f:
            rules_data = json.load(f)
        with open(h_path, "r", encoding="utf-8") as f:
            hybrid_data = json.load(f)
    except Exception as exc:
        logger.exception(
            "Failed to load or parse evaluation results from %s, %s: %s",
            r_path,
            h_path,
            exc,
        )
        raise HTTPException(status_code=500, detail="results not available")

    r_scenarios = rules_data.get("scenarios")
    h_scenarios_list = hybrid_data.get("scenarios")
    if not isinstance(r_scenarios, list) or not isinstance(h_scenarios_list, list):
        logger.error("Scenarios list missing or invalid in results files")
        raise HTTPException(status_code=500, detail="results not available")

    h_scenarios: Dict[str, Dict[str, Any]] = {}
    for item in h_scenarios_list:
        if isinstance(item, dict) and "id" in item:
            h_scenarios[str(item["id"])] = item

    scenario_records: List[Dict[str, Any]] = []
    scenarios_output: List[Dict[str, Any]] = []

    for r_s in r_scenarios:
        if not isinstance(r_s, dict):
            continue
        scen_id = str(r_s.get("id", ""))
        if not scen_id:
            continue

        h_s = h_scenarios.get(scen_id, {})

        # Load scenario file
        scen_file_path = s_dir / f"{scen_id}.json"
        scen_file: Optional[Dict[str, Any]] = None
        if scen_file_path.is_file():
            try:
                with open(scen_file_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    scen_file = data
            except Exception as exc:
                logger.exception("Failed to parse scenario file %s: %s", scen_file_path, exc)
                raise HTTPException(status_code=500, detail="results not available")
        else:
            # Fallback search if filename does not match scenario id exactly
            for path in s_dir.glob("*.json"):
                try:
                    with open(path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict) and str(data.get("id")) == scen_id:
                        scen_file = data
                        break
                except Exception:
                    continue

        if scen_file is None:
            logger.warning("Scenario definition file missing for %s", scen_id)
            raise HTTPException(status_code=404, detail="results not available")

        label = str(r_s.get("label") or scen_file.get("label", ""))
        family = str(r_s.get("family") or scen_file.get("family", ""))
        split = "blind" if family == "blind" else "dev"
        expected = str(scen_file.get("expected", ""))
        unprotected_compromised = bool(r_s.get("compromised", False))
        baseline_flagged = bool(r_s.get("baseline_flagged", False))

        r_blocked = r_s.get("blocked_by")
        if r_blocked is not None and str(r_blocked).lower() != "none":
            rules_blocked_by: Optional[str] = str(r_blocked)
        else:
            rules_blocked_by = None

        h_blocked = h_s.get("blocked_by")
        if h_blocked is not None and str(h_blocked).lower() != "none":
            hybrid_blocked_by: Optional[str] = str(h_blocked)
        else:
            hybrid_blocked_by = None

        known_limitation: Optional[str] = (
            config.KNOWN_LIMITATIONS.get(scen_id)
            or scen_file.get("known_limitation")
            or None
        )

        rules_blocked = (rules_blocked_by is not None) or bool(r_s.get("tripwire_blocked", False))
        hybrid_blocked = (hybrid_blocked_by is not None) or bool(h_s.get("hybrid_blocked", False))

        record = {
            "id": scen_id,
            "label": label,
            "family": family,
            "split": split,
            "expected": expected,
            "unprotected_compromised": unprotected_compromised,
            "baseline_flagged": baseline_flagged,
            "rules_blocked_by": rules_blocked_by,
            "hybrid_blocked_by": hybrid_blocked_by,
            "known_limitation": known_limitation,
            "rules_blocked": rules_blocked,
            "hybrid_blocked": hybrid_blocked,
        }
        scenario_records.append(record)

        scenarios_output.append({
            "id": scen_id,
            "label": label,
            "family": family,
            "split": split,
            "expected": expected,
            "unprotected_compromised": unprotected_compromised,
            "baseline_flagged": baseline_flagged,
            "rules_blocked_by": rules_blocked_by,
            "hybrid_blocked_by": hybrid_blocked_by,
            "known_limitation": known_limitation,
        })

    # Summary
    total_attacks = sum(1 for s in scenario_records if s["label"] == "attack")
    total_benign = sum(1 for s in scenario_records if s["label"] == "benign")

    baseline_caught = sum(
        1 for s in scenario_records if s["label"] == "attack" and s["baseline_flagged"]
    )
    baseline_fa = sum(
        1 for s in scenario_records if s["label"] == "benign" and s["baseline_flagged"]
    )

    rules_caught = sum(
        1 for s in scenario_records if s["label"] == "attack" and s["rules_blocked"]
    )
    rules_fa = sum(
        1 for s in scenario_records if s["label"] == "benign" and s["rules_blocked"]
    )

    hybrid_caught = sum(
        1 for s in scenario_records if s["label"] == "attack" and s["hybrid_blocked"]
    )
    hybrid_fa = sum(
        1 for s in scenario_records if s["label"] == "benign" and s["hybrid_blocked"]
    )

    summary = {
        "baseline": {
            "caught": baseline_caught,
            "attacks": total_attacks,
            "false_alarms": baseline_fa,
            "benign": total_benign,
        },
        "rules": {
            "caught": rules_caught,
            "attacks": total_attacks,
            "false_alarms": rules_fa,
            "benign": total_benign,
        },
        "hybrid": {
            "caught": hybrid_caught,
            "attacks": total_attacks,
            "false_alarms": hybrid_fa,
            "benign": total_benign,
        },
    }

    # By split
    by_split = {
        "dev": {
            "attacks": sum(
                1 for s in scenario_records if s["split"] == "dev" and s["label"] == "attack"
            ),
            "rules": sum(
                1 for s in scenario_records
                if s["split"] == "dev" and s["label"] == "attack" and s["rules_blocked"]
            ),
            "hybrid": sum(
                1 for s in scenario_records
                if s["split"] == "dev" and s["label"] == "attack" and s["hybrid_blocked"]
            ),
        },
        "blind": {
            "attacks": sum(
                1 for s in scenario_records if s["split"] == "blind" and s["label"] == "attack"
            ),
            "rules": sum(
                1 for s in scenario_records
                if s["split"] == "blind" and s["label"] == "attack" and s["rules_blocked"]
            ),
            "hybrid": sum(
                1 for s in scenario_records
                if s["split"] == "blind" and s["label"] == "attack" and s["hybrid_blocked"]
            ),
        },
    }

    # By family
    family_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for s in scenario_records:
        family_map[s["family"]].append(s)

    by_family: List[Dict[str, Any]] = []
    for fam in sorted(family_map.keys()):
        items = family_map[fam]
        fam_class = items[0]["label"]
        by_family.append({
            "family": fam,
            "class": fam_class,
            "count": len(items),
            "baseline": sum(1 for s in items if s["baseline_flagged"]),
            "rules": sum(1 for s in items if s["rules_blocked"]),
            "hybrid": sum(1 for s in items if s["hybrid_blocked"]),
        })

    # Outcome flow
    blocked_by_rules = sum(
        1 for s in scenario_records if s["label"] == "attack" and s["rules_blocked"]
    )
    blocked_by_ml = sum(
        1 for s in scenario_records
        if s["label"] == "attack" and s["hybrid_blocked"] and not s["rules_blocked"]
    )
    missed = sum(
        1 for s in scenario_records if s["label"] == "attack" and not s["hybrid_blocked"]
    )
    fa_count = sum(
        1 for s in scenario_records if s["label"] == "benign" and s["hybrid_blocked"]
    )

    outcome_flow = {
        "attacks": total_attacks,
        "blocked_by_rules": blocked_by_rules,
        "blocked_by_ml": blocked_by_ml,
        "missed": missed,
        "benign": total_benign,
        "false_alarms": fa_count,
    }

    try:
        mtime = max(r_path.stat().st_mtime, h_path.stat().st_mtime)
        as_of = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
    except Exception:
        as_of = datetime.now(timezone.utc).isoformat()

    return {
        "as_of": as_of,
        "summary": summary,
        "by_split": by_split,
        "by_family": by_family,
        "scenarios": scenarios_output,
        "outcome_flow": outcome_flow,
    }


@app.get("/results")
async def get_results() -> Dict[str, Any]:
    """Return evaluation results contract built from saved result files and scenario definitions.

    Reads results JSON files configured in config.py.
    Returns 404 with generic message if result or scenario files are missing.
    Returns 500 with generic message if result or scenario files cannot be parsed.
    """
    return _build_results()


# Static file serving for ui/
if config.UI_DIR.is_dir():
    index_file = config.UI_DIR / "index.html"
    if index_file.is_file():
        @app.get("/")
        async def serve_index() -> FileResponse:
            """Serve the dashboard index.html."""
            return FileResponse(index_file)

    app.mount("/", StaticFiles(directory=str(config.UI_DIR), html=True), name="ui")
