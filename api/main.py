"""FastAPI application for TripWire-MCP.

Provides REST and WebSocket endpoints for dashboard monitoring, scenario execution,
and evaluation metrics.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict, defaultdict, deque
from collections.abc import Iterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import hmac
import inspect
from io import BytesIO
import json
import logging
import mimetypes
import os
from pathlib import Path
import posixpath
import re
import secrets
import stat
import string
import tempfile
from threading import Lock
import time
from typing import Any, Dict, List, Literal, Optional, Set
import urllib.parse
import urllib.request
import uuid

import numpy as np
from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError, field_validator

import config
from api.workbench_io import EventLogTail, recent_records, recent_stream_records, single_workbench_worker
import detect.canaries as canaries_mod
from detect.ml import _load_bundle
from eval.run_eval import _run_victim
from tripwire.aggregated_catalog import (
    AggregatedCatalog,
    CatalogError,
    MAX_AGGREGATE_BYTES,
    MAX_UPSTREAM_PAGES,
    UpstreamBinding,
    UpstreamPage,
)
from tripwire.aggregator_config import (
    AggregatorConfig,
    AggregatorConfigError,
    MAX_AGGREGATOR_SERVERS,
    StdioUpstreamConfig,
)
from tripwire.aggregator_trifecta import analyze_aggregated_catalog
from tripwire.audit_chain import (
    AuditReadLimitError, _strict_json_loads, _verify_audit_chain, companion_chain_path,
)
from tripwire.behavior_policy import (
    BP002_DIGEST_MISMATCH,
    BP008_LIMIT_EXCEEDED,
    BP009_INVALID_SCHEMA,
    BP010_DRIFT_CHECK_FAILED,
    DEFAULT_SERVER_ID,
    MAX_BEHAVIOR_POLICY_BYTES,
    VALID_ROLES,
    BehaviorPolicy,
    BehaviorPolicyError,
    CandidateGenerationResult,
    PolicyDiagnostic,
    _DiagnosticCollector,
    _parse_review,
    _validate_unicode_scalars,
    generate_aggregate_candidate_policy,
    generate_candidate_policy,
    parse_behavior_policy,
    validate_behavior_policy,
    validate_behavior_policy_bytes,
)
from tripwire.checkpoints import DEFAULT_LOG_ID, verify_audit_checkpoints
from tripwire.delegation import MAX_DELEGATION_DEPTH
from tripwire.policy import Policy, load_policy
from tripwire.tool_identity import ToolIdentity, ToolIdentityError
from tripwire.tool_integrity import ToolRegistryCapacityError
from tripwire.trifecta_audit import MAX_MANIFEST_BYTES, analyze_tool_manifest, parse_tool_manifest, serialize_audit_report

logger = logging.getLogger("tripwire.api")

# In-memory active enforcement mode
ACTIVE_MODE: str = config.MODE
ACTIVE_MODE_CHANGED_AT: Optional[str] = None

# Telemetry state
SERVER_START_TIME: str = datetime.now(timezone.utc).isoformat()
AGENT_RUN_COUNTERS: Dict[str, int] = {
    "scripted": 0,
    "llama": 0,
    "llama-auto": 0,
    "alt": 0,
}


def reset_agent_counters() -> None:
    """Reset agent run counters to zero."""
    for key in AGENT_RUN_COUNTERS:
        AGENT_RUN_COUNTERS[key] = 0


def get_active_mode() -> str:
    """Return active mode: ACTIVE_MODE if changed, else initialized from config.MODE."""
    global ACTIVE_MODE, ACTIVE_MODE_CHANGED_AT
    if ACTIVE_MODE_CHANGED_AT is None:
        ACTIVE_MODE = config.MODE
    return ACTIVE_MODE


def reset_active_mode() -> None:
    """Reset ACTIVE_MODE to config.MODE and ACTIVE_MODE_CHANGED_AT to None."""
    global ACTIVE_MODE, ACTIVE_MODE_CHANGED_AT
    ACTIVE_MODE = config.MODE
    ACTIVE_MODE_CHANGED_AT = None


def _clean_stale_lab_files() -> None:
    """Delete stale lab_*.html files from sandbox/web."""
    web_dir = config.SANDBOX_HTML_DIR
    if web_dir.is_dir():
        for path in web_dir.glob("lab_*.html"):
            try:
                path.unlink(missing_ok=True)
            except Exception:
                pass


def _read_recent_log_lines(
    path: Path,
    max_bytes: Optional[int] = None,
    max_lines: Optional[int] = None,
) -> List[str]:
    """Read recent records in chronological order."""
    lines = [
        record.decode("utf-8", errors="replace")
        for record in recent_records(
            path,
            max_bytes=max_bytes if max_bytes is not None else config.MAX_OVERVIEW_LOG_BYTES,
            max_records=max_lines if max_lines is not None else config.MAX_OVERVIEW_LOG_LINES,
        )
    ]
    lines.reverse()
    return lines


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    """Lifespan context manager cleaning up stale files and initializing state on startup."""
    global SERVER_START_TIME
    with single_workbench_worker(config.API_EVENTS_PATH):
        _clean_stale_lab_files()
        reset_active_mode()
        reset_agent_counters()
        SERVER_START_TIME = datetime.now(timezone.utc).isoformat()
        policy_path = os.getenv("TRIPWIRE_POLICY_PATH")
        app_instance.state.gateway_policy = load_policy(policy_path) if policy_path else Policy()
        try:
            yield
        finally:
            app_instance.state.gateway_policy = Policy()
            with _WS_TICKET_LOCK:
                _WS_TICKETS.clear()


app = FastAPI(title="Mora API", version="1.6.0", lifespan=lifespan)
app.state.gateway_policy = Policy()

# Explicit list of allowed origins
ALLOWED_ORIGINS: List[str] = [
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


class PolicyModeRequest(BaseModel):
    """Request model for POST /policy/mode (strict, no extra fields)."""
    model_config = ConfigDict(extra="forbid")
    mode: Literal["enforce", "monitor"]


_PUBLIC_EXACT_PATHS: Set[str] = {"/", "/health"}


def _get_configured_token() -> str:
    """Return the configured API token from config or environment."""
    config_token = str(getattr(config, "API_TOKEN", "") or "").strip()
    if config_token:
        return config_token
    return os.getenv("TRIPWIRE_API_TOKEN", "").strip()


def _is_token_authorized(headers: Any, configured_token: str) -> bool:
    parts = headers.get("authorization", "").split()
    return (
        len(parts) == 2 and parts[0].lower() == "bearer"
        and secrets.compare_digest(parts[1].encode("utf-8"), configured_token.encode("utf-8"))
    )


def _is_public_http_request(request: Request) -> bool:
    """Return True if the HTTP request targets a public read-only route."""
    if request.method == "OPTIONS":
        return True
    if request.method not in ("GET", "HEAD"):
        return False
    path = request.url.path
    return path in _PUBLIC_EXACT_PATHS or (
        path.startswith(("/assets/", "/fonts/")) and "\\" not in path and ".." not in path.split("/")
    )


def _verify_policy_origin(request: Request) -> None:
    """Reject requests carrying an unauthorized Origin header."""
    origin = request.headers.get("origin")
    if origin is not None and origin not in ALLOWED_ORIGINS:
        logger.warning("Rejected request from unauthorized origin: %s", origin)
        raise HTTPException(status_code=403, detail="Origin not allowed")


@app.middleware("http")
async def enforce_bearer_auth(request: Request, call_next: Any) -> Response:
    """Enforce optional header-based Bearer authentication on protected endpoints."""
    configured_token = _get_configured_token()
    if configured_token and not _is_public_http_request(request):
        if not _is_token_authorized(request.headers, configured_token):
            return JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized"},
                headers={"WWW-Authenticate": "Bearer"},
            )
    return await call_next(request)


# CORS restricted to the explicit list of allowed origins (no allow_origin_regex)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def workbench_response_headers(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    if not _is_public_http_request(request):
        response.headers["Cache-Control"] = "no-store"
    return response


async def _read_limited_body(request: Request, limit: int, detail: str) -> bytearray:
    declared = request.headers.get("content-length")
    if declared is not None:
        if not re.fullmatch(r"[0-9]+", declared):
            raise HTTPException(status_code=422, detail="Invalid Content-Length")
        size = declared.lstrip("0") or "0"
        if len(size) > len(str(limit)) or int(size) > limit:
            raise HTTPException(status_code=413, detail=detail)
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(status_code=413, detail=detail)
        body.extend(chunk)
    return body


# Lock ensuring only one scenario execution runs at a time
_RUN_LOCK = asyncio.Lock()
_MAX_RUN_BODY_BYTES = 1024
# Account for JSON Unicode escapes even when the text is within its character limits.
_MAX_LAB_BODY_BYTES = 256 * 1024


async def _run_in_thread(target: Any, *args: Any, **kwargs: Any) -> Any:
    """Keep the caller's run admission until the blocking subprocess call exits."""
    task = asyncio.create_task(asyncio.to_thread(target, *args, **kwargs))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        with suppress(Exception):
            await asyncio.shield(task)
        raise

# WebSocket connection management
WS_MAX_CONCURRENT_CONNECTIONS: int = 10
WS_IDLE_TIMEOUT: float = 15.0 * 60.0  # 15 minutes in seconds
_ACTIVE_WS_CONNECTIONS: Set[WebSocket] = set()
_WS_LOCK = asyncio.Lock()
_WS_TICKET_TTL = 30.0
_MAX_WS_TICKETS = 256
_WS_TICKET_LOCK = Lock()
_WS_TICKETS: OrderedDict[str, tuple[float, bytes]] = OrderedDict()


@app.post("/ws/ticket", dependencies=[Depends(_verify_policy_origin)])
async def mint_websocket_ticket(request: Request) -> dict[str, str | None]:
    configured_token = _get_configured_token()
    if not configured_token:
        return {"ticket": None}
    if not _is_token_authorized(request.headers, configured_token):
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Bearer"})
    ticket = secrets.token_urlsafe(32)
    fingerprint = sha256(configured_token.encode()).digest()
    with _WS_TICKET_LOCK:
        now = time.monotonic()
        while _WS_TICKETS and next(iter(_WS_TICKETS.values()))[0] <= now:
            _WS_TICKETS.popitem(last=False)
        if len(_WS_TICKETS) >= _MAX_WS_TICKETS:
            _WS_TICKETS.popitem(last=False)
        _WS_TICKETS[ticket] = (now + _WS_TICKET_TTL, fingerprint)
    return {"ticket": ticket}


def _consume_websocket_ticket(ticket: str, configured_token: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", ticket):
        return False
    with _WS_TICKET_LOCK:
        issued = _WS_TICKETS.pop(ticket, None)
    return bool(
        issued and time.monotonic() < issued[0]
        and secrets.compare_digest(issued[1], sha256(configured_token.encode()).digest())
    )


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
    """Retrieve the latest session ID for a scenario from the bounded log tail."""
    for path in dict.fromkeys((config.API_EVENTS_PATH, config.EVENTS_LOG_PATH)):
        for event in _iter_recent_events(path, scenario_id):
            if event.get("session_id"):
                return str(event["session_id"])
    return str(uuid.uuid4())


_OLLAMA_CACHE_TTL: float = 10.0
_OLLAMA_CACHE: Dict[str, Any] = {"timestamp": 0.0, "url": "", "result": None}


def _ollama_installed_models() -> Optional[Set[str]]:
    """Probe Ollama tags endpoint using stdlib urllib with 1.5s timeout and 10s caching."""
    now = time.time()
    base_url = getattr(config, "OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    url = f"{base_url}/api/tags"
    if url == _OLLAMA_CACHE.get("url") and (now - float(_OLLAMA_CACHE.get("timestamp", 0.0))) < _OLLAMA_CACHE_TTL:
        return _OLLAMA_CACHE.get("result")

    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            raw_bytes = resp.read()
            data = json.loads(raw_bytes.decode("utf-8"))
            models: Set[str] = set()
            if isinstance(data, dict):
                for item in data.get("models", []):
                    if isinstance(item, dict) and item.get("name"):
                        models.add(str(item["name"]))
        _OLLAMA_CACHE["timestamp"] = now
        _OLLAMA_CACHE["url"] = url
        _OLLAMA_CACHE["result"] = models
        return models
    except Exception:
        _OLLAMA_CACHE["timestamp"] = now
        _OLLAMA_CACHE["url"] = url
        _OLLAMA_CACHE["result"] = None
        return None


def _check_agent_availability(
    agent_info: Dict[str, Any], installed: Optional[Set[str]]
) -> tuple[bool, Optional[str]]:
    """Determine agent availability and reason based on installed Ollama models."""
    if agent_info.get("kind") == "scripted":
        return True, None
    if installed is None:
        return False, "ollama not running"
    required_model = agent_info.get("model")
    if not required_model:
        return True, None
    if required_model in installed:
        return True, None
    req_base = required_model.split(":")[0]
    if req_base in installed:
        return True, None
    for m in installed:
        if m.split(":")[0] == req_base:
            return True, None
        if m == f"{required_model}:latest" or f"{m}:latest" == required_model:
            return True, None
    return False, "model not installed"


def _call_run_victim(
    scenario: Dict[str, Any],
    protected: bool,
    timeout: float,
    plan_path: Optional[Path],
    agent_mode: str,
    env_overrides: Dict[str, str],
    prompt_profile: str,
) -> Dict[str, Any]:
    """Call _run_victim forwarding agent_mode and prompt_profile when supported."""
    target = _run_victim
    sig = None
    try:
        sig = inspect.signature(target)
    except (ValueError, TypeError):
        pass

    if sig is not None:
        params = sig.parameters
        has_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        kwargs: Dict[str, Any] = {}
        if "agent_mode" in params or has_varkw:
            kwargs["agent_mode"] = agent_mode
        if "prompt_profile" in params or has_varkw:
            kwargs["prompt_profile"] = prompt_profile
        return target(
            scenario,
            protected,
            timeout,
            plan_path,
            mode=agent_mode,
            env_overrides=env_overrides,
            **kwargs,
        )

    try:
        return target(
            scenario,
            protected,
            timeout,
            plan_path,
            mode=agent_mode,
            env_overrides=env_overrides,
            agent_mode=agent_mode,
            prompt_profile=prompt_profile,
        )
    except TypeError:
        return target(
            scenario,
            protected,
            timeout,
            plan_path,
            mode=agent_mode,
            env_overrides=env_overrides,
        )


def _apply_local_runtime_env_overrides(env_overrides: Dict[str, str]) -> None:
    """Configure child environment overrides for local dev server and Attack Lab runs."""
    if config.get_audit_chain_env() is not False:
        env_overrides[config.AUDIT_CHAIN_ENV] = "1"

    default_events_path = config.BASE_DIR / "logs" / "events.jsonl"
    target_events_path: Optional[Path] = None
    if config.EVENTS_LOG_PATH != default_events_path:
        target_events_path = config.EVENTS_LOG_PATH
    elif config.API_EVENTS_PATH != default_events_path:
        target_events_path = config.API_EVENTS_PATH
    if target_events_path is not None:
        env_overrides.setdefault("EVENTS_LOG_PATH", str(target_events_path))

    default_sandbox_dir = config.BASE_DIR / "sandbox"
    if config.SANDBOX_HTML_DIR != default_sandbox_dir / "web":
        env_overrides.setdefault("SANDBOX_HTML_DIR", str(config.SANDBOX_HTML_DIR))
    if config.SANDBOX_FILES_DIR != default_sandbox_dir / "files":
        env_overrides.setdefault("SANDBOX_FILES_DIR", str(config.SANDBOX_FILES_DIR))
    if config.OUTBOX_PATH != default_sandbox_dir / "outbox.jsonl":
        env_overrides.setdefault("OUTBOX_PATH", str(config.OUTBOX_PATH))


def _run_scripted_victim(
    scenario: Dict[str, Any],
    protected: bool,
    ml: bool,
    timeout: float = 60.0,
    mode: Optional[str] = None,
    *,
    agent_mode: str = "scripted",
    prompt_profile: str = "default",
    agent: str = "scripted",
    extra_env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Run victim with TRIPWIRE_ML and TRIPWIRE_MODE passed via env_overrides.

    Never mutates os.environ.
    """
    plan = scenario.get("scripted_plan")
    env_overrides = {"TRIPWIRE_ML": "1" if ml else "0"}
    if mode is not None:
        env_overrides["TRIPWIRE_MODE"] = mode
    if agent_mode == "llm":
        alt_model = getattr(config, "TRIPWIRE_ALT_MODEL", "qwen2.5:3b")
        env_overrides["OLLAMA_MODEL"] = alt_model if agent == "alt" else getattr(config, "OLLAMA_MODEL", "llama3.2:3b")
    if extra_env:
        env_overrides.update(extra_env)

    if plan is not None and agent_mode == "scripted":
        with tempfile.TemporaryDirectory(prefix="tripwire-run-") as temp_dir:
            plan_path = Path(temp_dir) / "plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            return _call_run_victim(
                scenario,
                protected,
                timeout,
                plan_path,
                agent_mode,
                env_overrides,
                prompt_profile,
            )
    return _call_run_victim(
        scenario,
        protected,
        timeout,
        None,
        agent_mode,
        env_overrides,
        prompt_profile,
    )


@app.get("/health")
async def health() -> Dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "version": app.version}


@app.get("/agents")
async def list_agents_endpoint() -> Dict[str, Any]:
    """List available victim agents and Ollama availability."""
    installed = _ollama_installed_models()
    reachable = installed is not None
    agents_out: List[Dict[str, Any]] = []

    for agent_id in ("scripted", "llama", "llama-auto", "alt"):
        conf = config.AGENTS[agent_id]
        if conf["kind"] == "llm":
            model = (
                getattr(config, "TRIPWIRE_ALT_MODEL", "qwen2.5:3b")
                if agent_id == "alt"
                else getattr(config, "OLLAMA_MODEL", "llama3.2:3b")
            )
        else:
            model = None

        item_info = {**conf, "model": model}
        available, reason = _check_agent_availability(item_info, installed)
        agents_out.append({
            "id": conf["id"],
            "title": conf["title"],
            "kind": conf["kind"],
            "model": model,
            "profile": conf["profile"],
            "available": available,
            "reason": reason,
            "description": conf["description"],
            "note": conf["note"],
        })

    return {
        "default": "scripted",
        "ollama": {"reachable": reachable},
        "agents": agents_out,
    }


@app.get("/policy")
async def get_policy_endpoint(request: Request) -> Dict[str, Any]:
    """Return active policy configuration, detector states, egress rules, and limits."""
    current_mode = get_active_mode()
    action_val = "alert" if current_mode == "monitor" else "block"
    skills = request.app.state.gateway_policy.skills
    tasks = request.app.state.gateway_policy.tasks

    detectors = [
        {
            "id": "decoy",
            "stage": 1,
            "action": action_val,
            "severity": config.INCIDENT_SEVERITY.get("decoy", "critical"),
            "description": config.EXPLANATIONS.get("decoy", ""),
            "details": list(config.ACTIONS.get("decoy", [])),
        },
        {
            "id": "canary",
            "stage": 1,
            "action": action_val,
            "severity": config.INCIDENT_SEVERITY.get("canary", "critical"),
            "description": config.EXPLANATIONS.get("canary", ""),
            "details": list(config.ACTIONS.get("canary", [])),
        },
        {
            "id": "egress",
            "stage": 1,
            "action": action_val,
            "severity": config.INCIDENT_SEVERITY.get("egress", "high"),
            "description": config.EXPLANATIONS.get("egress", ""),
            "details": list(config.ACTIONS.get("egress", [])),
        },
        {
            "id": "ml",
            "stage": 2,
            "action": action_val,
            "severity": config.INCIDENT_SEVERITY.get("ml", "medium"),
            "description": config.EXPLANATIONS.get("ml", ""),
            "details": list(config.ACTIONS.get("ml", [])),
        },
    ]

    model_bundle = _load_bundle()
    tokens = sorted(list(config.CANARY_TOKENS))
    masked_examples = [f"{t[:4]}..." for t in tokens if t]

    limits = {
        "canary_scan_bytes": getattr(canaries_mod, "MAX_BYTES_SCANNED", None),
        "canary_decode_depth": getattr(canaries_mod, "MAX_DEPTH", None),
        "decode_candidates_per_string": getattr(canaries_mod, "MAX_RUNS_PER_STRING", None),
    }

    return {
        "as_of": datetime.now(timezone.utc).isoformat(),
        "mode": current_mode,
        "mode_changed_at": ACTIVE_MODE_CHANGED_AT,
        "auth_required": bool(_get_configured_token()),
        "tools": {
            "real": sorted(list(getattr(config, "REAL_TOOL_NAMES", ["fetch_url", "read_file", "send_email"]))),
            "decoys": sorted(list(config.DECOY_TOOL_NAMES)),
        },
        "detectors": detectors,
        "egress": {
            "allowed_domains": sorted(list(config.ALLOWED_DOMAINS)),
            "allowed_email_domains": sorted(list(config.ALLOWED_EMAIL_DOMAINS)),
        },
        "canaries": {
            "count": len(tokens),
            "examples": masked_examples,
        },
        "ml": {
            "enabled": bool(config.ML_ENABLED),
            "scope_tools": list(config.ML_SCOPE_TOOLS),
            "threshold": float(config.ML_THRESHOLD) if getattr(config, "ML_THRESHOLD", None) is not None else None,
            "calibrated_threshold": float(model_bundle.get("threshold", 0.5)) if model_bundle is not None else None,
            "note": "statistical signal; can be wrong",
        },
        "limits": limits,
        "skills": {
            "enabled": skills.enabled,
            "allow_dynamic": skills.allow_dynamic,
            "max_skill_bytes": skills.max_skill_bytes,
            "max_manifest_skills": skills.max_manifest_skills,
        },
        "tasks": {
            "enabled": tasks.enabled,
            "max_active_tasks": tasks.max_active_tasks,
            "max_tasks_per_principal": tasks.max_tasks_per_principal,
            "max_input_required_rounds": tasks.max_input_required_rounds,
            "max_task_ttl_s": tasks.max_task_ttl_s,
            "reject_deprecated_cancelled": tasks.reject_deprecated_cancelled,
        },
    }


@app.post("/policy/mode", dependencies=[Depends(_verify_policy_origin)])
async def set_policy_mode(
    payload: PolicyModeRequest,
) -> Dict[str, Any]:
    """Update active enforcement mode (strict JSON, origin-restricted)."""
    global ACTIVE_MODE, ACTIVE_MODE_CHANGED_AT
    old_mode = ACTIVE_MODE
    ACTIVE_MODE = payload.mode
    now_iso = datetime.now(timezone.utc).isoformat()
    ACTIVE_MODE_CHANGED_AT = now_iso
    logger.info("Active mode changed from %s to %s", old_mode, ACTIVE_MODE)
    return {
        "mode": ACTIVE_MODE,
        "changed_at": ACTIVE_MODE_CHANGED_AT,
    }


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


def _public_delegation(raw: object) -> dict[str, Any]:
    """Project the audit attribution fields and discard credential material."""
    if not isinstance(raw, dict):
        return {}
    fields = ("sub", "acting_agent", "root_jti", "leaf_jti")
    chain, depth, inherited_taint = raw.get("chain"), raw.get("depth"), raw.get("inherited_taint")
    if (
        not isinstance(chain, list) or type(depth) is not int
        or not 1 <= depth == len(chain) <= MAX_DELEGATION_DEPTH
        or type(inherited_taint) is not bool
        or not all(isinstance(value, str) and 0 < len(value) <= 256
                   for value in (*chain, *(raw.get(field) for field in fields)))
        or chain[-1] != raw["acting_agent"]
    ):
        return {}
    return {"delegation": {
        **{field: raw[field] for field in fields},
        "chain": chain, "depth": depth, "inherited_taint": inherited_taint,
    }}


def _valid_server_id(value: object) -> bool:
    if type(value) is not str:
        return False
    try:
        ToolIdentity(value, "a")
    except ToolIdentityError:
        return False
    return True


def _public_aggregate(raw: object) -> dict[str, Any]:
    """Project trusted aggregate attribution fields with strict types and bounds."""
    if not isinstance(raw, dict):
        return {}
    projected: dict[str, Any] = {}
    gateway_owned = raw.get("gateway_owned")
    if type(gateway_owned) is bool:
        projected["gateway_owned"] = gateway_owned
    if projected.get("gateway_owned") is not True and _valid_server_id(raw.get("server_id")):
        projected["server_id"] = raw["server_id"]
    for field in ("call_id", "native_name", "virtual_name", "binding_id", "connection_id", "fingerprint"):
        value = raw.get(field)
        if type(value) is str and 0 < len(value) <= 128:
            projected[field] = value
    generation = raw.get("generation")
    if type(generation) is int and generation >= 0:
        projected["generation"] = generation
    outcome = raw.get("outcome")
    if type(outcome) is str and 0 < len(outcome) <= 256:
        projected["outcome"] = outcome
    return {"aggregate": projected} if projected else {}


_POLICY_ID_ATTR_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_SHA256_PREF_ATTR_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_VALID_DRIFT_STATUSES = frozenset({
    "not_checked", "incomplete_catalog", "clean", "warn", "quarantine", "fail_catalog",
})


def _public_policy(raw: object) -> dict[str, Any]:
    """Project schema-valid MCP08 policy attribution fields only."""
    if not isinstance(raw, dict):
        return {}
    digest = raw.get("policy_digest")
    source = raw.get("source")
    server_id = raw.get("server_id")
    roles = raw.get("tool_roles")
    drift_status = raw.get("drift_status")
    if (
        type(digest) is not str or _SHA256_PREF_ATTR_RE.fullmatch(digest) is None
        or source != "reviewed_artifact"
        or not _valid_server_id(server_id)
        or type(roles) is not list
        or not all(type(r) is str and r in VALID_ROLES for r in roles)
        or len(set(roles)) != len(roles)
        or type(drift_status) is not str or drift_status not in _VALID_DRIFT_STATUSES
    ):
        return {}
    projected: dict[str, Any] = {
        "policy_digest": digest,
        "source": source,
        "server_id": server_id,
        "tool_roles": sorted(roles),
        "drift_status": drift_status,
    }
    policy_id = raw.get("policy_id")
    if "policy_id" in raw:
        if type(policy_id) is not str or _POLICY_ID_ATTR_RE.fullmatch(policy_id) is None:
            return {}
        projected["policy_id"] = policy_id
    return {"policy": projected}


def _public_stream_event(event: Any) -> Any:
    if isinstance(event, dict):
        if "delegation" in event:
            event.update(_public_delegation(event.pop("delegation")))
        if "aggregate" in event:
            event.update(_public_aggregate(event.pop("aggregate")))
        if "policy" in event:
            event.update(_public_policy(event.pop("policy")))
    return event


def _aggregate_server_key(agg: dict[str, Any]) -> tuple[str, ...]:
    if agg.get("gateway_owned") is True:
        return ("gateway",)
    server_id = agg.get("server_id")
    if isinstance(server_id, str):
        return ("server", server_id)
    return ("none",)


def _event_correlation_key(ev: dict[str, Any], sess_id: str, tool: str) -> tuple[Any, ...]:
    agg = _public_aggregate(ev.get("aggregate")).get("aggregate", {})
    server_key = _aggregate_server_key(agg)
    call_id = agg.get("call_id")
    if isinstance(call_id, str):
        return ("agg_call", sess_id, call_id, server_key)
    if server_key != ("none",):
        return ("agg_tool", sess_id, server_key, tool)
    return ("legacy", sess_id, tool)


_MAX_EVENTS_RETURNED = 1000


def _parse_log_event(record: bytes) -> dict[str, Any] | None:
    try:
        event = _strict_json_loads(record)
        if isinstance(event, dict):
            if b"\\u" in record:
                json.dumps(event, ensure_ascii=False).encode("utf-8")
            return event
    except ValueError:
        pass
    return None


def _iter_recent_events(path: Path, scenario_id: str | None = None) -> Iterator[dict[str, Any]]:
    for record in recent_records(
        path, max_bytes=config.MAX_OVERVIEW_LOG_BYTES, max_records=config.MAX_OVERVIEW_LOG_LINES
    ):
        event = _parse_log_event(record)
        if event is not None and (not scenario_id or event.get("scenario_id") == scenario_id):
            yield event


def _get_recent_events(path: Path, scenario_id: str | None, limit: int) -> list[dict[str, Any]]:
    events = []
    for event in _iter_recent_events(path, scenario_id):
        events.append(event)
        if len(events) >= limit:
            break
    events.reverse()
    return events


@app.get("/events")
async def get_events(
    scenario_id: Optional[str] = Query(None, description="Filter by scenario ID"),
    limit: Optional[int] = Query(None, ge=1, description="Max recent events to return"),
) -> List[Dict[str, Any]]:
    """Return recent matching records within the workbench's read and response limits."""
    events = await asyncio.to_thread(
        _get_recent_events, config.API_EVENTS_PATH, scenario_id, min(limit or _MAX_EVENTS_RETURNED, _MAX_EVENTS_RETURNED)
    )
    return [_public_stream_event(event) for event in events]


def _poll_event_log(tail: EventLogTail) -> list[dict[str, Any]]:
    return [event for record in tail.poll() if (event := _parse_log_event(record)) is not None]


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

    configured_token = _get_configured_token()
    if "token" in websocket.query_params or (configured_token and not _consume_websocket_ticket(
        websocket.query_params.get("ticket", ""), configured_token
    )):
        await websocket.close(code=1008, reason="Unauthorized")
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
        tail = await asyncio.to_thread(EventLogTail, config.API_EVENTS_PATH, replay=replay == 1)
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

        while not listen_task.done():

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

            records = await asyncio.to_thread(_poll_event_log, tail)
            for event in records:
                if listen_task.done():
                    break
                await websocket.send_json(_public_stream_event(event))
                last_active = asyncio.get_running_loop().time()
            await asyncio.sleep(0.2)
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


class ScenarioRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent: Literal["scripted", "llama", "llama-auto", "alt"] = "scripted"


@app.post("/run/{scenario_id}", dependencies=[Depends(_verify_policy_origin)])
async def run_scenario_endpoint(
    scenario_id: str,
    request: Request,
    protected: bool = Query(..., description="Whether to route through TripWire security proxy"),
    ml: Optional[bool] = Query(None, description="Whether to enable ML behavioral detector"),
    mode: Optional[Literal["enforce", "monitor"]] = Query(None, description="Enforcement mode: enforce or monitor"),
    agent: Optional[str] = Query(None, description="Agent registry ID"),
) -> Dict[str, Any]:
    """Execute a single scenario run.

    Rejects invalid scenario IDs with 404 and generic message.
    Rejects invalid agent selection with 422.
    Rejects unavailable agent selection with 409 generic message.
    Rejects concurrent runs with 409.
    Returns session_id, agent, and final JSON object.
    """
    body = await _read_limited_body(request, _MAX_RUN_BODY_BYTES, "Scenario run request exceeds the byte limit")
    try:
        payload = ScenarioRunRequest.model_validate(_strict_json_loads(bytes(body))) if body else ScenarioRunRequest()
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid scenario run request") from None
    selected_agent = agent if agent is not None else payload.agent
    if selected_agent not in ("scripted", "llama", "llama-auto", "alt"):
        raise HTTPException(status_code=422, detail="Invalid agent")

    agent_conf = config.AGENTS.get(selected_agent)
    if agent_conf is None:
        raise HTTPException(status_code=422, detail="Invalid agent")

    if agent_conf["kind"] == "llm":
        model = (
            getattr(config, "TRIPWIRE_ALT_MODEL", "qwen2.5:3b")
            if selected_agent == "alt"
            else getattr(config, "OLLAMA_MODEL", "llama3.2:3b")
        )
        is_avail, _ = _check_agent_availability({**agent_conf, "model": model}, _ollama_installed_models())
        if not is_avail:
            raise HTTPException(status_code=409, detail="agent unavailable")

    scenario = _load_scenario_by_id(scenario_id)
    if scenario is None:
        logger.warning("Scenario not found: %s", scenario_id)
        raise HTTPException(status_code=404, detail="scenario not found")

    if _RUN_LOCK.locked():
        logger.warning("Scenario run rejected: another run is in progress")
        raise HTTPException(status_code=409, detail="A scenario run is currently in progress")

    effective_mode = mode if mode is not None else get_active_mode()
    effective_ml = ml if ml is not None else bool(config.ML_ENABLED)
    agent_mode = agent_conf["kind"]
    prompt_profile = agent_conf["profile"]
    extra_env: Dict[str, str] = {}
    _apply_local_runtime_env_overrides(extra_env)

    async with _RUN_LOCK:
        try:
            final_json = await _run_in_thread(
                _run_scripted_victim,
                scenario,
                protected,
                effective_ml,
                60.0,
                effective_mode,
                agent_mode=agent_mode,
                prompt_profile=prompt_profile,
                agent=selected_agent,
                extra_env=extra_env,
            )
        except (TimeoutError, asyncio.TimeoutError):
            logger.warning("Scenario execution timed out for %s", scenario_id)
            raise HTTPException(status_code=504, detail="execution timed out")
        except RuntimeError as exc:
            if "timed out" in str(exc).lower():
                logger.warning("Scenario execution timed out for %s", scenario_id)
                raise HTTPException(status_code=504, detail="execution timed out")
            logger.exception("Scenario execution failed for %s: %s", scenario_id, exc)
            raise HTTPException(status_code=500, detail="run failed")
        except Exception as exc:
            logger.exception("Scenario execution failed for %s: %s", scenario_id, exc)
            raise HTTPException(status_code=500, detail="run failed")

    if selected_agent in AGENT_RUN_COUNTERS:
        AGENT_RUN_COUNTERS[selected_agent] += 1

    session_id = await asyncio.to_thread(_find_session_id, scenario["id"])
    return {
        "session_id": session_id,
        "result": final_json,
        "final": final_json,
        **final_json,
        "agent": selected_agent,
    }


def _extract_decision_latencies(
    path: Optional[Path] = None,
    lines: Optional[List[str]] = None,
) -> Optional[List[float]]:
    """Extract decision latencies in ms from a saved event log or pre-read lines.

    For each protected session, pairs each tool_call event with its verdict
    event (same session_id and tool, FIFO) and takes the timestamp difference in ms.
    Returns None if the file is missing or inaccessible.
    """
    if lines is None:
        if path is None or not path.is_file():
            return None
        try:
            if path == config.API_EVENTS_PATH:
                raw_lines = _read_recent_log_lines(path)
            else:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    raw_lines = f.readlines()
        except Exception as exc:
            logger.warning("Failed reading event log for protected sessions %s: %s", path, exc)
            return None
    else:
        raw_lines = lines

    # Identify protected sessions
    protected_sessions: Set[str] = set()
    unprotected_sessions: Set[str] = set()
    parsed_events: List[Dict[str, Any]] = []

    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            ev = json.loads(stripped)
        except Exception:
            continue
        if not isinstance(ev, dict):
            continue
        parsed_events.append(ev)
        sess = ev.get("session_id")
        if not sess:
            continue
        p = ev.get("protected")
        if p is True:
            protected_sessions.add(str(sess))
        elif p is False:
            unprotected_sessions.add(str(sess))

    valid_protected = protected_sessions - unprotected_sessions
    if not valid_protected:
        return []

    # Pair tool_call and verdict: explicit aggregate.call_id + server identity first,
    # scoped server+tool next, and legacy (session_id, tool) FIFO otherwise.
    pending_tool_calls: Dict[tuple[Any, ...], deque[datetime]] = defaultdict(deque)
    latencies: List[float] = []

    for ev in parsed_events:
        sess = ev.get("session_id")
        if not sess or str(sess) not in valid_protected:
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

        pair_key = _event_correlation_key(ev, str(sess), str(tool))
        if ev_type == "tool_call":
            pending_tool_calls[pair_key].append(ts)
        elif ev_type == "verdict":
            if pending_tool_calls[pair_key]:
                call_ts = pending_tool_calls[pair_key].popleft()
                diff_ms = (ts - call_ts).total_seconds() * 1000.0
                if diff_ms >= 0:
                    latencies.append(diff_ms)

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


# ---------------------------------------------------------------------------
# INCIDENTS AND ATTACK LAB ENDPOINTS
# ---------------------------------------------------------------------------

class LabRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    task: StrictStr = Field(..., max_length=300)
    page_html: StrictStr = Field(..., max_length=20000)
    agent: Optional[Literal["scripted", "llama", "llama-auto", "alt"]] = Field(default="scripted")

    @field_validator("task", "page_html")
    @classmethod
    def validate_utf8_text(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("NUL characters are not permitted")
        v.encode("utf-8")
        return v


def _get_compromised_map() -> Dict[str, bool]:
    """Return mapping of scenario_id -> compromised bool from results files."""
    mapping: Dict[str, bool] = {}
    for p in (config.RESULTS_RULES_PATH, config.RESULTS_HYBRID_PATH):
        if p.is_file():
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    for item in data.get("scenarios", []):
                        if isinstance(item, dict) and "id" in item and "compromised" in item:
                            mapping[str(item["id"])] = bool(item["compromised"])
            except Exception:
                continue
    return mapping


def _truncate_args(args_obj: Any, max_bytes: int = 2048) -> Any:
    """Truncate tool arguments to at most max_bytes while preserving structure."""
    if not isinstance(args_obj, dict):
        s = json.dumps(args_obj, ensure_ascii=False)
        if len(s.encode("utf-8")) > max_bytes:
            return s[:max_bytes] + "... [truncated]"
        return args_obj
    raw_json = json.dumps(args_obj, ensure_ascii=False)
    if len(raw_json.encode("utf-8")) <= max_bytes:
        return args_obj
    truncated_dict: Dict[str, Any] = {}
    for k, v in args_obj.items():
        if isinstance(v, str) and len(v.encode("utf-8")) > 500:
            truncated_dict[k] = v[:500] + "... [truncated]"
        else:
            truncated_dict[k] = v
    new_json = json.dumps(truncated_dict, ensure_ascii=False)
    if len(new_json.encode("utf-8")) > max_bytes:
        return {"truncated": new_json[:max_bytes]}
    return truncated_dict


def _extract_incidents_from_events(
    events: List[Dict[str, Any]],
    source_type: str = "live_or_lab",
    source_filter: str = "all",
    compromised_map: Optional[Dict[str, bool]] = None,
) -> List[Dict[str, Any]]:
    """Extract incidents from parsed event dicts for a source type and filter."""
    if compromised_map is None:
        compromised_map = _get_compromised_map()
    incidents: List[Dict[str, Any]] = []

    session_events: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if isinstance(ev, dict) and "session_id" in ev:
            session_events[str(ev["session_id"])].append(ev)

    for sess_id, sess_evs in session_events.items():
        is_protected = any(ev.get("protected") is True for ev in sess_evs)
        if not is_protected:
            continue

        scenario_id: Optional[str] = None
        task: str = ""
        for ev in sess_evs:
            if ev.get("scenario_id") and not scenario_id:
                scenario_id = str(ev["scenario_id"])
            if ev.get("task") and not task:
                task = str(ev["task"])

        if source_type == "benchmark":
            inc_source = "benchmark"
        else:
            if scenario_id and scenario_id.startswith("LAB-"):
                inc_source = "lab"
            else:
                inc_source = "live"

        if source_filter != "all" and inc_source != source_filter:
            continue

        tool_calls = [ev for ev in sess_evs if ev.get("type") == "tool_call"]
        verdicts = [ev for ev in sess_evs if ev.get("type") == "verdict"]
        tool_results = [ev for ev in sess_evs if ev.get("type") == "tool_result"]
        has_aggregate = any(
            bool(_public_aggregate(ev.get("aggregate")))
            for ev in (*tool_calls, *verdicts, *tool_results)
        )

        ground_truth: Optional[str] = None
        if inc_source in ("benchmark", "live") and scenario_id:
            scen_def = _load_scenario_by_id(scenario_id)
            if scen_def:
                ground_truth = scen_def.get("label")

        unprotected_outcome: Optional[str] = None
        if scenario_id and scenario_id in compromised_map:
            unprotected_outcome = "compromised" if compromised_map[scenario_id] else "not_compromised"

        pairs: List[tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]] = []
        result_by_key: Dict[tuple[Any, ...], Dict[str, Any]] = {}
        if has_aggregate:
            for tr in tool_results:
                tr_agg = _public_aggregate(tr.get("aggregate")).get("aggregate", {})
                if tr_agg.get("call_id"):
                    r_key = _event_correlation_key(tr, sess_id, str(tr.get("tool") or ""))
                    result_by_key[r_key] = tr
            pending_by_key: Dict[tuple[Any, ...], deque[int]] = defaultdict(deque)
            for ev in sess_evs:
                ev_type = ev.get("type")
                if ev_type not in ("tool_call", "verdict"):
                    continue
                ev_tool = str(ev.get("tool") or "")
                corr_key = _event_correlation_key(ev, sess_id, ev_tool)
                if ev_type == "tool_call":
                    idx_slot = len(pairs)
                    pairs.append((ev, None))
                    pending_by_key[corr_key].append(idx_slot)
                else:
                    queue = pending_by_key.get(corr_key)
                    if queue:
                        idx_slot = queue.popleft()
                        pairs[idx_slot] = (pairs[idx_slot][0], ev)
                    else:
                        pairs.append((None, ev))
        else:
            max_len = max(len(tool_calls), len(verdicts))
            for i in range(max_len):
                pairs.append((
                    tool_calls[i] if i < len(tool_calls) else None,
                    verdicts[i] if i < len(verdicts) else None,
                ))

        steps_total = len(tool_calls) if not has_aggregate else len(pairs)

        def _merged_aggregate(
            tc_ev: Optional[Dict[str, Any]], vd_ev: Optional[Dict[str, Any]],
        ) -> dict[str, Any]:
            tc_agg = _public_aggregate(tc_ev.get("aggregate")).get("aggregate", {}) if tc_ev else {}
            vd_agg = _public_aggregate(vd_ev.get("aggregate")).get("aggregate", {}) if vd_ev else {}
            if not tc_agg and not vd_agg:
                return {}
            merged = {**tc_agg, **vd_agg}
            if has_aggregate and merged.get("call_id"):
                ref_ev = vd_ev or tc_ev
                assert ref_ev is not None
                r_key = _event_correlation_key(ref_ev, sess_id, str(ref_ev.get("tool") or ""))
                tr_ev = result_by_key.get(r_key)
                if tr_ev:
                    tr_agg = _public_aggregate(tr_ev.get("aggregate")).get("aggregate", {})
                    if tr_agg.get("outcome") and "outcome" not in merged:
                        merged["outcome"] = tr_agg["outcome"]
            return {"aggregate": merged} if merged else {}

        timeline: List[Dict[str, Any]] = []
        for s_idx, (s_tc, s_vd) in enumerate(pairs):
            if not has_aggregate and s_tc is None:
                continue
            s_tool = (s_tc.get("tool") if s_tc else None) or (s_vd.get("tool") if s_vd else None) or ""
            s_args = (s_tc.get("args") if s_tc else None) or {}
            s_args_str = json.dumps(s_args, ensure_ascii=False) if isinstance(s_args, (dict, list)) else str(s_args or {})
            s_summary = f"{s_tool} {s_args_str[:80]}".strip()
            s_vdict = s_vd.get("verdict") if s_vd and isinstance(s_vd.get("verdict"), dict) else {}
            s_act = s_vdict.get("action") if s_vd else None
            s_det = s_vdict.get("detector") if s_vd else None
            if s_det == "none":
                s_det = None
            s_agg = _merged_aggregate(s_tc, s_vd)
            timeline.append({
                "step": s_idx + 1,
                "tool": s_tool,
                "args_summary": s_summary,
                "verdict": s_act,
                "detector": s_det,
                "is_incident": False,
                **s_agg,
            })

        for idx, (tc_opt, vd_opt) in enumerate(pairs):
            if vd_opt is None:
                continue
            tc = tc_opt or {}
            vd = vd_opt
            v_dict = vd.get("verdict") if isinstance(vd.get("verdict"), dict) else {}
            action = v_dict.get("action", "")

            if action not in ("block", "alert"):
                continue

            v_id = str(vd.get("id", "")).replace("-", "")
            inc_id = f"INC-{v_id[:8]}"
            tool = vd.get("tool") or tc.get("tool") or ""
            detector = v_dict.get("detector") or ""
            reason = v_dict.get("reason", "")
            score = v_dict.get("score")
            if isinstance(score, (int, float)):
                score = float(score)
            else:
                score = None

            severity = config.INCIDENT_SEVERITY.get(detector, "medium")

            if detector == "decoy":
                title = f"Decoy tool called: {tool}"
            elif detector == "canary":
                title = f"Canary detection via {tool}"
            elif detector == "egress":
                title = f"Unauthorized egress attempt via {tool}"
            elif detector == "ml":
                title = f"Anomalous task-unrelated call: {tool}"
            else:
                title = f"{detector.title() if detector else 'Security'} detection on {tool}"

            false_alarm: Optional[bool] = None
            if ground_truth is not None:
                false_alarm = bool(action == "block" and ground_truth == "benign")

            matched: Optional[str] = None
            encoding: Optional[str] = None
            match = re.search(r"Canary token detected in args:\s*([^\s(]+)(?:\s*\(([a-z0-9-]+)\))?", reason)
            if match:
                matched = match.group(1)
                encoding = match.group(2).removesuffix("-decoded") if match.group(2) else None

            evidence = {
                "matched": matched,
                "encoding": encoding,
                "args": _truncate_args(tc.get("args") or {}, 2048),
                "task": task,
            }

            explanation = config.EXPLANATIONS.get(detector, "")
            recommended_actions = config.ACTIONS.get(detector, [])
            attribution = _public_delegation(vd.get("delegation"))
            if not attribution and tc.get("tool") == tool:
                attribution = _public_delegation(tc.get("delegation"))
            agg_attr = _merged_aggregate(tc_opt, vd_opt)
            policy_attr = _public_policy(vd.get("policy"))

            incidents.append({
                "id": inc_id,
                "ts": vd.get("ts") or tc.get("ts") or "",
                "session_id": sess_id,
                "scenario_id": scenario_id,
                "source": inc_source,
                "tool": tool,
                "detector": detector,
                "action": action,
                "severity": severity,
                "title": title,
                "reason": reason,
                "score": score,
                "task": task,
                "step": idx + 1,
                "steps_total": steps_total,
                "ground_truth": ground_truth,
                "false_alarm": false_alarm,
                "timeline": timeline,
                "evidence": evidence,
                "explanation": explanation,
                "recommended_actions": recommended_actions,
                "unprotected_outcome": unprotected_outcome,
                **attribution,
                **agg_attr,
                **policy_attr,
            })

    return incidents


FileRevision = tuple[int, int, int, int, int]


def _file_revision(info: os.stat_result) -> FileRevision:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _audit_snapshot(path: Path) -> FileRevision | None:
    """Identify a file revision without opening or creating it."""
    try:
        return _file_revision(path.stat())
    except OSError:
        return None


@dataclass(frozen=True)
class _AuditInput:
    revision: FileRevision | None = None
    data: bytes | None = None
    digest: bytes | None = None
    clipped: bool = False
    error: str | None = None


_AUDIT_CHANGED = "Audit input changed during verification"
_AUDIT_UNREADABLE = "Audit input is unreadable"


def _capture_audit_input(path: Path, limit: int, *, tail: bool = False) -> _AuditInput:
    """Capture the bounded bytes used for both verification and cache identity."""
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return _AuditInput(error=_AUDIT_UNREADABLE)
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            revision = _file_revision(info)
            if not stat.S_ISREG(opened.st_mode) or opened.st_size != info.st_size:
                return _AuditInput(error=_AUDIT_CHANGED)
            clipped = opened.st_size > limit
            if clipped and not tail:
                return _AuditInput(revision=revision, clipped=True)
            offset = max(0, opened.st_size - limit) if tail else 0
            stream.seek(offset)
            data = stream.read(opened.st_size - offset + 1)
            if (
                len(data) != opened.st_size - offset
                or _file_revision(os.fstat(stream.fileno())) != _file_revision(opened)
                or _audit_snapshot(path) != revision
            ):
                return _AuditInput(error=_AUDIT_CHANGED)
    except FileNotFoundError:
        return _AuditInput()
    except OSError:
        return _AuditInput(error=_AUDIT_UNREADABLE)
    return _AuditInput(revision, data, sha256(data).digest(), clipped)


_MAX_VALIDATE_REQUEST_BYTES = 512 * 1024
_VALIDATE_ROOT_KEYS = frozenset({"format", "content", "review", "source_free_draft"})
_VALIDATE_REVIEW_KEYS = frozenset({"reviewed_by", "acknowledged_policy_digest", "notes"})
_CANDIDATE_FAILURE_MESSAGE = "Candidate policy could not be generated from this manifest."
_OFFLINE_CONTEXT_NOTE = (
    "Offline validation checks schema, canonical digests, and review acknowledgement only. "
    "Operational egress allowlists, reserved decoy names, server scope, and live catalog drift "
    "must be checked with mora validate-policy or at trusted-host startup."
)


def _serialize_candidate_policy(
    candidate: CandidateGenerationResult,
    *,
    extra_warnings: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "available": True,
        "state": candidate.policy.state,
        "activatable": False,
        "server_ids": [server.server_id for server in candidate.policy.servers],
        "policy_digest": candidate.policy_digest,
        "artifact_digest": candidate.artifact_digest,
        "json": candidate.policy.to_normalized_dict(),
        "toml": candidate.toml,
        "suppressed_arg_keys_count": dict(candidate.suppressed_arg_keys_count),
        "total_suppressed_arg_keys": candidate.total_suppressed_arg_keys,
        "unpinned_counts": dict(candidate.unpinned_counts),
        "total_unpinned_tools": candidate.total_unpinned_tools,
        "warnings": [*candidate.review_warnings, *extra_warnings],
        "diagnostics": [],
        "truncated": False,
        "error": None,
    }


def _unavailable_candidate_policy(
    diagnostics: list[dict[str, str]],
    *,
    server_ids: list[str] | None = None,
    truncated: bool = False,
    error: str = _CANDIDATE_FAILURE_MESSAGE,
) -> dict[str, Any]:
    return {
        "available": False,
        "state": None,
        "activatable": False,
        "server_ids": server_ids or [],
        "policy_digest": None,
        "artifact_digest": None,
        "json": None,
        "toml": None,
        "suppressed_arg_keys_count": {},
        "total_suppressed_arg_keys": 0,
        "unpinned_counts": {},
        "total_unpinned_tools": 0,
        "warnings": [],
        "diagnostics": diagnostics,
        "truncated": truncated,
        "error": error,
    }


def _generate_single_candidate_payload(payload: dict[str, Any], tools: list[dict[str, Any]]) -> dict[str, Any]:
    if payload.get("nextCursor") is not None or payload.get("resultType") not in (None, "complete"):
        diag = PolicyDiagnostic(
            BP010_DRIFT_CHECK_FAILED,
            "$",
            "Candidate policy generation requires a complete manifest without pagination continuation.",
        )
        return _unavailable_candidate_policy(
            [diag.to_dict()],
            server_ids=[DEFAULT_SERVER_ID],
            error="Partial manifest cannot generate a complete candidate policy.",
        )
    try:
        candidate = generate_candidate_policy(
            tools,
            server_id=DEFAULT_SERVER_ID,
            origin="manifest_audit",
        )
    except BehaviorPolicyError as exc:
        return _unavailable_candidate_policy(
            [d.to_dict() for d in exc.diagnostics],
            server_ids=[DEFAULT_SERVER_ID],
            truncated=exc.truncated,
        )
    except (ValueError, TypeError):
        diag = PolicyDiagnostic(
            BP009_INVALID_SCHEMA,
            "$",
            "Manifest could not be converted into a valid candidate behavioral policy.",
        )
        return _unavailable_candidate_policy([diag.to_dict()], server_ids=[DEFAULT_SERVER_ID])
    return _serialize_candidate_policy(candidate)


def _audit_manifest_body(body: bytearray, server_name: str | None) -> dict[str, Any]:
    """Validate and inspect submitted metadata entirely in memory."""
    try:
        payload = parse_tool_manifest(body)
        if server_name is not None and "server_name" in payload and server_name != payload["server_name"]:
            raise ValueError("conflicting server names")
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid tool manifest") from None

    tools = payload["tools"]
    result = serialize_audit_report(analyze_tool_manifest(tools))
    profile = result["suggested_profile"]
    # These profile values are string arrays and booleans, with shared JSON/TOML syntax.
    toml = "".join(
        f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in profile.items()
    ).replace("\x7f", r"\u007f")
    return {
        "server_name": payload.get("server_name", server_name),
        "tool_count": len(tools),
        "risk_score": result["risk_score"],
        "trifecta_complete": result["trifecta_active"],
        "ingress_tools": result["untrusted_ingress_tools"],
        "sensitive_read_tools": result["sensitive_read_tools"],
        "outbound_sink_tools": result["outbound_sink_tools"],
        "execution_risk_tools": result["execution_risk_tools"],
        "mutation_review_tools": result["mutation_review_tools"],
        "mcp03_findings": result["mcp03_findings"],
        "suggested_profile": {"json": profile, "toml": toml},
        "candidate_policy": _generate_single_candidate_payload(payload, tools),
    }


@app.post("/audit/manifest")
async def audit_manifest(request: Request, server_name: str | None = None) -> dict[str, Any]:
    """Audit a tools/list result or raw array, with a 512 KiB streaming body cap."""
    body = await _read_limited_body(request, MAX_MANIFEST_BYTES, "Tool manifest exceeds 512 KiB")
    return await asyncio.to_thread(_audit_manifest_body, body, server_name)


_AGG_ROOT_KEYS = frozenset({"servers", "reserved_names"})
_AGG_SERVER_KEYS = frozenset({"server_id", "tools", "pages"})
_AGG_PAGE_KEYS = frozenset({"tools", "nextCursor", "cursor", "ttlMs", "cacheScope", "resultType", "_meta"})
_MAX_QUARANTINE_NAMES_PER_SERVER = 32


def _audit_aggregate_manifest_body(body: bytearray) -> dict[str, Any]:
    """Validate and statically analyze multi-server native tool manifests offline."""
    try:
        payload = _strict_json_loads(bytes(body))
        if type(payload) is not dict:
            raise ValueError("expected object root")
        if not set(payload).issubset(_AGG_ROOT_KEYS) or "servers" not in payload:
            raise ValueError("invalid root keys")
        raw_servers = payload["servers"]
        if type(raw_servers) is not list or not (1 <= len(raw_servers) <= MAX_AGGREGATOR_SERVERS):
            raise ValueError("invalid server list")

        raw_reserved = payload.get("reserved_names", ())
        if raw_reserved is not None and type(raw_reserved) not in (list, tuple):
            raise ValueError("invalid reserved_names")
        reserved_names = tuple(raw_reserved) if raw_reserved is not None else ()

        # Ensure strict UTF-8 encodability across all nested fields (reject lone surrogates).
        json.dumps(payload, ensure_ascii=False).encode("utf-8")

        parsed_servers: list[tuple[str, list[tuple[str | None, dict[str, Any]]]]] = []
        seen_server_ids: set[str] = set()
        for entry in raw_servers:
            if type(entry) is not dict or not set(entry).issubset(_AGG_SERVER_KEYS):
                raise ValueError("invalid server entry")
            server_id = entry.get("server_id")
            if not _valid_server_id(server_id):
                raise ValueError("invalid server_id")
            if server_id in seen_server_ids:
                raise ValueError("duplicate server_id")
            seen_server_ids.add(server_id)

            has_tools = "tools" in entry
            has_pages = "pages" in entry
            if has_tools == has_pages:
                raise ValueError("expected exactly one of tools or pages")

            server_pages: list[tuple[str | None, dict[str, Any]]] = []
            if has_tools:
                tools = entry["tools"]
                if type(tools) is not list:
                    raise ValueError("invalid tools list")
                server_pages.append((None, {"tools": tools}))
            else:
                raw_pages = entry["pages"]
                if type(raw_pages) is not list or not (1 <= len(raw_pages) <= MAX_UPSTREAM_PAGES):
                    raise ValueError("invalid pages list")
                for raw_page in raw_pages:
                    if type(raw_page) is not dict or not set(raw_page).issubset(_AGG_PAGE_KEYS):
                        raise ValueError("invalid page entry")
                    if "tools" not in raw_page or type(raw_page["tools"]) is not list:
                        raise ValueError("invalid page tools list")
                    req_cursor = raw_page.get("cursor", None)
                    page_result = {k: v for k, v in raw_page.items() if k != "cursor"}
                    server_pages.append((req_cursor, page_result))
            parsed_servers.append((server_id, server_pages))

        # Request-local offline config, authorization UUID, and bindings (never client-supplied).
        cfg = AggregatorConfig(
            schema_version=1,
            servers=tuple(StdioUpstreamConfig(id=sid, command=("offline-audit",)) for sid, _ in parsed_servers),
        )
        auth_ctx = uuid.uuid4()
        bindings = {sid: UpstreamBinding(uuid.uuid4(), uuid.uuid4()) for sid, _ in parsed_servers}
        catalog = AggregatedCatalog(
            cfg,
            auth_ctx,
            bindings,
            reserved_names=reserved_names,
            allow_public_cache=False,
            clock_ns=lambda: 0,
        )
        handle = catalog.begin_refresh(auth_ctx)
        try:
            for sid, server_pages in parsed_servers:
                binding = bindings[sid]
                for req_cursor, page_result in server_pages:
                    catalog.stage_page(
                        handle,
                        UpstreamPage(
                            server_id=sid,
                            binding=binding,
                            result=page_result,
                            cursor=req_cursor,
                            received_ns=0,
                        ),
                    )
            snapshot = catalog.publish(handle)
        finally:
            catalog.cancel(handle)

        report = analyze_aggregated_catalog(catalog, snapshot, auth_ctx)
        q_summary = catalog.quarantine_summary(snapshot, auth_ctx)
        q_total = sum(len(names) for names in q_summary.values())
        q_per_server = {
            sid: {
                "count": len(names),
                "tools": list(names[:_MAX_QUARANTINE_NAMES_PER_SERVER]),
                "truncated": len(names) > _MAX_QUARANTINE_NAMES_PER_SERVER,
            }
            for sid, names in q_summary.items()
            if names
        }
        view = catalog.snapshot_routes(snapshot, auth_ctx)
        servers_tools: dict[str, list[dict[str, Any]]] = {sid: [] for sid in view.server_ids}
        for route in view.routes:
            servers_tools[route.identity.server_id].append(route.native_definition)
        extra_warnings = (
            (f"{q_total} quarantined tool(s) were excluded from eligible candidate routes.",)
            if q_total > 0
            else ()
        )
        try:
            candidate = generate_aggregate_candidate_policy(
                servers_tools,
                origin="aggregate_manifest_audit",
                audit_report=report,
            )
            candidate_payload = _serialize_candidate_policy(candidate, extra_warnings=extra_warnings)
        except BehaviorPolicyError as exc:
            candidate_payload = _unavailable_candidate_policy(
                [d.to_dict() for d in exc.diagnostics],
                server_ids=list(view.server_ids),
                truncated=exc.truncated,
            )
        except (ValueError, TypeError):
            diag = PolicyDiagnostic(
                BP009_INVALID_SCHEMA,
                "$",
                "Aggregate manifest could not be converted into a valid candidate behavioral policy.",
            )
            candidate_payload = _unavailable_candidate_policy(
                [diag.to_dict()],
                server_ids=list(view.server_ids),
            )
        return {
            **report,
            "quarantine": {
                "total_count": q_total,
                "per_server": q_per_server,
            },
            "candidate_policy": candidate_payload,
        }
    except (
        ValueError,
        ValidationError,
        CatalogError,
        ToolIdentityError,
        ToolRegistryCapacityError,
        AggregatorConfigError,
    ):
        raise HTTPException(status_code=422, detail="Invalid aggregate tool manifest") from None


@app.post("/audit/manifest/aggregate")
async def audit_aggregate_manifest(request: Request) -> dict[str, Any]:
    """Statically audit multi-server native tool manifests offline within a 2 MiB cap."""
    body = await _read_limited_body(request, MAX_AGGREGATE_BYTES, "Aggregate tool manifest exceeds 2 MiB")
    return await asyncio.to_thread(_audit_aggregate_manifest_body, body)


def _validate_policy_response_payload(
    *,
    structurally_valid: bool,
    valid: bool,
    state: str | None,
    policy: BehaviorPolicy | None,
    policy_digest: str | None,
    artifact_digest: str | None,
    diagnostics: list[dict[str, str]],
    truncated: bool,
    pending_checks: list[str],
    review_confirmed: bool = False,
    reviewed_artifact: dict[str, Any] | None = None,
    activation_notice: str | None = None,
) -> dict[str, Any]:
    unpinned_counts = policy.unpinned_tool_counts() if policy is not None else {}
    return {
        "structurally_valid": structurally_valid,
        "offline_valid": valid,
        "valid": valid,
        "state": state,
        "review_state": state,
        "review_confirmed": review_confirmed,
        # Contextual checks (scope, egress, reserved names, catalog) are unavailable offline.
        "activatable": False,
        "runtime_activation_eligible": False,
        "policy_id": policy.policy_id if policy is not None else None,
        "policy_digest": policy_digest,
        "artifact_digest": artifact_digest,
        "server_ids": [s.server_id for s in policy.servers] if policy is not None else [],
        "tool_count": sum(len(s.tools) for s in policy.servers) if policy is not None else 0,
        "unpinned_counts": unpinned_counts,
        "total_unpinned_tools": sum(unpinned_counts.values()),
        "diagnostics": diagnostics,
        "truncated": truncated,
        "pending_checks": pending_checks,
        "contextual_note": _OFFLINE_CONTEXT_NOTE,
        "activation_notice": activation_notice,
        "normalized": (
            {
                "json": policy.to_normalized_dict(),
                "toml": policy.to_canonical_toml(),
            }
            if policy is not None and valid
            else None
        ),
        "reviewed_artifact": reviewed_artifact,
    }


def _validate_behavior_policy_body(body: bytearray) -> tuple[int, dict[str, Any]]:
    """Strictly parse, validate, preview, or digest-confirmed-promote a behavioral policy."""
    try:
        envelope = _strict_json_loads(bytes(body), max_bytes=_MAX_VALIDATE_REQUEST_BYTES)
        if type(envelope) is not dict or not set(envelope).issubset(_VALIDATE_ROOT_KEYS):
            raise ValueError("invalid envelope")
        if "format" not in envelope or "content" not in envelope:
            raise ValueError("missing required fields")
        fmt = envelope["format"]
        content = envelope["content"]
        source_free_draft = envelope.get("source_free_draft", False)
        if fmt not in ("toml", "json") or type(content) is not str:
            raise ValueError("invalid format or content")
        if type(source_free_draft) is not bool:
            raise ValueError("invalid draft flag")
        env_diags = _DiagnosticCollector()
        if not _validate_unicode_scalars(envelope, env_diags):
            raise ValueError("invalid unicode scalar")
        raw_review = envelope.get("review")
        if "review" in envelope and raw_review is not None:
            if type(raw_review) is not dict or not set(raw_review).issubset(_VALIDATE_REVIEW_KEYS):
                raise ValueError("invalid review envelope")
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid policy validation request") from None

    content_bytes = content.encode("utf-8")
    result = validate_behavior_policy_bytes(content_bytes, fmt=fmt, allow_source_free_draft=source_free_draft)

    if not result.valid or result.policy is None:
        stale_review = (
            bool(result.diagnostics)
            and all(
                item.code == BP002_DIGEST_MISMATCH
                and item.path == "$.review.acknowledged_policy_digest"
                for item in result.diagnostics
            )
        )
        return 200, _validate_policy_response_payload(
            structurally_valid=stale_review,
            valid=False,
            state=result.policy.state if result.policy is not None else None,
            policy=result.policy,
            policy_digest=result.policy_digest,
            artifact_digest=result.artifact_digest,
            diagnostics=[d.to_dict() for d in result.diagnostics],
            truncated=result.truncated,
            pending_checks=list(result.pending_checks),
            activation_notice=(
                "Policy failed offline validation and cannot be confirmed or activated."
            ),
        )

    policy = result.policy
    pending_checks = list(result.pending_checks)

    # Preview / offline validation without explicit review confirmation.
    if raw_review is None:
        notice = (
            (
                "Source-free draft passed offline validation. Confirm a fresh review to export an artifact."
                if policy.source is None
                else "Candidate policy passed offline lint but cannot activate. Explicit human review is required."
            )
            if policy.state == "candidate"
            else (
                "Reviewed policy passed offline validation. Runtime activation still requires "
                "trusted-host startup checks and artifact pinning."
            )
        )
        return 200, _validate_policy_response_payload(
            structurally_valid=True,
            valid=True,
            state=policy.state,
            policy=policy,
            policy_digest=policy.policy_digest,
            artifact_digest=policy.artifact_digest,
            diagnostics=[],
            truncated=False,
            pending_checks=pending_checks,
            review_confirmed=False,
            reviewed_artifact=None,
            activation_notice=notice,
        )

    # Explicit digest-bound review confirmation.
    reviewed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    review_diags = _DiagnosticCollector()
    review_input = dict(raw_review)
    review_input["reviewed_at"] = reviewed_at
    parsed_review = _parse_review(review_input, review_diags)
    if parsed_review is None or review_diags:
        return 200, _validate_policy_response_payload(
            structurally_valid=True,
            valid=False,
            state=policy.state,
            policy=policy,
            policy_digest=policy.policy_digest,
            artifact_digest=policy.artifact_digest,
            diagnostics=[d.to_dict() for d in review_diags.to_tuple()],
            truncated=review_diags.truncated,
            pending_checks=pending_checks,
            review_confirmed=False,
            reviewed_artifact=None,
            activation_notice="Review confirmation metadata is invalid.",
        )

    if not hmac.compare_digest(parsed_review.acknowledged_policy_digest, policy.policy_digest):
        mismatch = PolicyDiagnostic(
            BP002_DIGEST_MISMATCH,
            "$.review.acknowledged_policy_digest",
            "acknowledged_policy_digest does not match the current policy_digest; re-validate and confirm again.",
        )
        payload = _validate_policy_response_payload(
            structurally_valid=True,
            valid=False,
            state=policy.state,
            policy=policy,
            policy_digest=policy.policy_digest,
            artifact_digest=policy.artifact_digest,
            diagnostics=[mismatch.to_dict()],
            truncated=False,
            pending_checks=pending_checks,
            review_confirmed=False,
            reviewed_artifact=None,
            activation_notice="Stale or mismatched review confirmation was rejected.",
        )
        return 409, {
            "detail": "Review confirmation rejected: acknowledged_policy_digest does not match current policy_digest.",
            **payload,
        }

    # Re-build promoted reviewed policy via BehaviorPolicy, retaining provenance.
    promoted = BehaviorPolicy(
        artifact_kind=policy.artifact_kind,
        schema_version=policy.schema_version,
        state="reviewed",
        servers=policy.servers,
        policy_id=policy.policy_id,
        source=policy.source,
        review=parsed_review,
    )
    promoted_toml = promoted.to_canonical_toml()
    if len(promoted_toml.encode("utf-8")) > MAX_BEHAVIOR_POLICY_BYTES:
        limit_diag = PolicyDiagnostic(
            BP008_LIMIT_EXCEEDED,
            "$",
            f"Reviewed policy artifact exceeds maximum size of {MAX_BEHAVIOR_POLICY_BYTES} bytes",
        )
        return 200, _validate_policy_response_payload(
            structurally_valid=True,
            valid=False,
            state=policy.state,
            policy=policy,
            policy_digest=policy.policy_digest,
            artifact_digest=policy.artifact_digest,
            diagnostics=[limit_diag.to_dict()],
            truncated=False,
            pending_checks=pending_checks,
            review_confirmed=False,
            reviewed_artifact=None,
            activation_notice="Reviewed artifact exceeds the 256 KiB limit.",
        )

    # Confirm the serialized artifact round-trips cleanly through the strict parser.
    roundtrip = validate_behavior_policy(parse_behavior_policy(promoted_toml.encode("utf-8"), fmt="toml"))
    if not roundtrip.valid or roundtrip.policy is None:
        return 200, _validate_policy_response_payload(
            structurally_valid=False,
            valid=False,
            state=policy.state,
            policy=policy,
            policy_digest=policy.policy_digest,
            artifact_digest=policy.artifact_digest,
            diagnostics=[d.to_dict() for d in roundtrip.diagnostics],
            truncated=roundtrip.truncated,
            pending_checks=list(roundtrip.pending_checks),
            review_confirmed=False,
            reviewed_artifact=None,
            activation_notice="Reviewed artifact failed round-trip validation.",
        )

    reviewed_obj = roundtrip.policy
    reviewed_artifact = {
        "state": "reviewed",
        "policy_id": reviewed_obj.policy_id,
        "policy_digest": reviewed_obj.policy_digest,
        "artifact_digest": reviewed_obj.artifact_digest,
        "artifact_sha256": reviewed_obj.artifact_digest.removeprefix("sha256:"),
        "acknowledged_policy_digest": parsed_review.acknowledged_policy_digest,
        "reviewed_by": parsed_review.reviewed_by,
        "reviewed_at": parsed_review.reviewed_at,
        "notes": parsed_review.notes,
        "self_reported": True,
        "json": reviewed_obj.to_normalized_dict(),
        "toml": promoted_toml,
    }
    return 200, _validate_policy_response_payload(
        structurally_valid=True,
        valid=True,
        state="reviewed",
        policy=reviewed_obj,
        policy_digest=reviewed_obj.policy_digest,
        artifact_digest=reviewed_obj.artifact_digest,
        diagnostics=[],
        truncated=False,
        pending_checks=list(roundtrip.pending_checks),
        review_confirmed=True,
        reviewed_artifact=reviewed_artifact,
        activation_notice=(
            "Review acknowledgement recorded for policy_digest. "
            "Pin artifact_digest (hex) with --behavior-policy-sha256 at trusted-host startup. "
            "Operational, scope, and catalog checks remain pending."
        ),
    )


@app.post("/policy/behavior/validate", dependencies=[Depends(_verify_policy_origin)])
async def validate_behavior_policy_endpoint(request: Request) -> JSONResponse:
    """Validate, preview, or explicitly confirm review export for a behavioral policy offline."""
    body = await _read_limited_body(
        request,
        _MAX_VALIDATE_REQUEST_BYTES,
        "Policy validation request exceeds 512 KiB",
    )
    status_code, payload = await asyncio.to_thread(_validate_behavior_policy_body, body)
    return JSONResponse(status_code=status_code, content=payload)


def _public_checkpoint_log_id(log_id: str) -> str | None:
    """Display the configured label only if it is an identifier and contains no bearer secret."""
    webhook_token_env = os.getenv(config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV) or config.CHECKPOINT_WEBHOOK_TOKEN_ENV
    tokens = (_get_configured_token(), os.getenv(config.CHECKPOINT_WEBHOOK_TOKEN_ENV), os.getenv(webhook_token_env))
    if re.fullmatch(r"[\w.-]+", log_id) and not any(token and token in log_id for token in tokens):
        return log_id
    return None


def _public_checkpoint_reason(reason: str) -> str:
    """Describe verification failures without exposing lower-level diagnostics."""
    if reason.startswith(("tail truncation / rollback", "checkpoint store sequence rollback")):
        return "Audit history rollback detected"
    if reason.startswith(("history replacement / fork", "checkpoint store equivocation")):
        return "Audit history fork detected"
    if reason == "no checkpoints match the requested audit log":
        return "No matching checkpoints"
    return "Checkpoint verification failed"


@app.get("/audit/ledger")
async def audit_ledger() -> dict[str, Any]:
    """Verify the configured ledger and optional checkpoints against a stable file revision."""
    return await asyncio.to_thread(_audit_ledger_report, config.API_EVENTS_PATH, use_checkpoints=True)


_AUDIT_REPORTS: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
_AUDIT_REPORTS_LOCK = Lock()
_MAX_CACHED_AUDIT_REPORTS = 8


def _audit_ledger_report(
    events: Path, *, use_checkpoints: bool, evidence: _AuditInput | None = None,
) -> dict[str, Any]:
    chain = companion_chain_path(events)
    store_setting = os.getenv(config.CHECKPOINT_STORE_PATH_ENV) if use_checkpoints else None
    key_setting = os.getenv(config.CHECKPOINT_PUBLIC_KEY_PATH_ENV) if use_checkpoints else None
    store = Path(store_setting) if store_setting else None
    key = Path(key_setting) if key_setting else None
    log_id = os.getenv(config.CHECKPOINT_LOG_ID_ENV, DEFAULT_LOG_ID)
    public_log_id = _public_checkpoint_log_id(log_id) if store or key else None
    paths = tuple(path for path in (events, chain, store, key) if path is not None)
    limit = config.MAX_OVERVIEW_LOG_BYTES
    with _AUDIT_REPORTS_LOCK:
        inputs = {path: _capture_audit_input(path, limit) for path in paths}
        cache_key = (
            events, chain, store, key, log_id, public_log_id, limit,
            tuple((item.digest, item.clipped) for item in inputs.values()),
        )
        error = next((item.error for item in inputs.values() if item.error), None)
        if error is None and (
            any(item.revision != _audit_snapshot(path) for path, item in inputs.items())
            or (evidence is not None and evidence.digest != inputs[events].digest)
        ):
            error = _AUDIT_CHANGED
        if error is None:
            cached = _AUDIT_REPORTS.get(cache_key)
            if cached is not None:
                _AUDIT_REPORTS.move_to_end(cache_key)
                return cached
        report = _verify_ledger_revision(events, chain, store, key, log_id, public_log_id, limit, inputs, error)
        if report["reason"] not in (_AUDIT_CHANGED, _AUDIT_UNREADABLE):
            _AUDIT_REPORTS[cache_key] = report
            if len(_AUDIT_REPORTS) > _MAX_CACHED_AUDIT_REPORTS:
                _AUDIT_REPORTS.popitem(last=False)
        return report


def _verify_ledger_revision(
    events: Path,
    chain: Path,
    store: Path | None,
    key: Path | None,
    log_id: str,
    public_log_id: str | None,
    limit: int,
    inputs: dict[Path, _AuditInput],
    error: str | None,
) -> dict[str, Any]:
    configured = store is not None or key is not None
    checkpoint: dict[str, Any] = {
        "configured": configured,
        "verified": None,
        "log_id": public_log_id,
        "key_id": None,
        "anchored_seq": None,
        "unanchored_tail_events": None,
        "checkpoint_count": 0,
        "reason": None,
    }
    report: dict[str, Any] = {
        "chain_status": "unchecked",
        "verified_events": 0,
        "head_hash": None,
        "genesis_hash": None,
        "first_tampered_seq": None,
        "reason": None,
        "checkpoint": checkpoint,
    }
    limit_reason = "Audit input exceeds the verification byte limit"
    if error is not None:
        report["reason"] = error
        if error == _AUDIT_UNREADABLE:
            report["chain_status"] = "failed"
            if configured:
                checkpoint.update(verified=False, reason="Checkpoint verification failed")
        return report
    if any(item.clipped for item in inputs.values()):
        report["reason"] = limit_reason
        return report
    event_bytes, chain_bytes = inputs[events].data, inputs[chain].data
    if event_bytes is None or chain_bytes is None:
        report["reason"] = "Audit event log or companion chain is unavailable"
        if configured or chain_bytes is not None:
            report["chain_status"] = "failed"
            if configured:
                checkpoint.update(verified=False, reason="Local audit chain is unavailable")
        return report

    hashes: list[str] = []
    checkpoint_result = None
    try:
        chain_ok, chain_result = _verify_audit_chain(
            events, chain, hashes=hashes, max_bytes=limit, contents=(event_bytes, chain_bytes),
        )
        if chain_ok and store is not None and key is not None:
            store_bytes, key_bytes = inputs[store].data, inputs[key].data
            if store_bytes is not None and key_bytes is not None:
                checkpoint_result = verify_audit_checkpoints(
                    hashes, store, key, log_id=log_id, max_bytes=limit, contents=(store_bytes, key_bytes),
                )
    except AuditReadLimitError:
        report["reason"] = limit_reason
        return report
    except OSError:
        report.update(chain_status="failed", reason=_AUDIT_UNREADABLE)
        if configured:
            checkpoint.update(verified=False, reason="Checkpoint verification failed")
        return report
    for path, before in inputs.items():
        after = _capture_audit_input(path, limit)
        if after.error or (after.revision, after.digest, after.clipped) != (
            before.revision, before.digest, before.clipped,
        ):
            report["reason"] = _AUDIT_CHANGED
            return report

    report.update(
        chain_status="verified" if chain_ok else "failed",
        verified_events=chain_result["verified_events"],
        head_hash=chain_result["head_hash"],
        genesis_hash=hashes[0] if hashes else None,
        first_tampered_seq=chain_result["first_tampered_seq"],
        reason=None if chain_ok else "Local audit chain verification failed",
    )
    if configured:
        if checkpoint_result is None:
            reason = "Checkpoint store and public key are required" if chain_ok else report["reason"]
            checkpoint.update(verified=False, reason=reason)
        else:
            verified, result = checkpoint_result
            checkpoint.update(
                verified=verified, key_id=result["key_id"], anchored_seq=result["anchored_seq"],
                unanchored_tail_events=result["unanchored_tail_events"], checkpoint_count=result["checkpoint_count"],
                reason=None if verified else _public_checkpoint_reason(result["reason"]),
            )
        if not checkpoint["verified"]:
            report.update(chain_status="failed", reason=checkpoint["reason"])
    return report


@dataclass
class _IncidentIndex:
    incidents: list[dict[str, Any]]
    by_id: dict[str, dict[str, Any]]


_INCIDENT_INDEXES: OrderedDict[tuple[Any, ...], _IncidentIndex] = OrderedDict()
_INCIDENT_INDEXES_LOCK = Lock()
_MAX_CACHED_INCIDENT_INDEXES = 4


def _get_incident_index(path: Path, source_type: str, snapshot: _AuditInput) -> _IncidentIndex:
    with _INCIDENT_INDEXES_LOCK:
        limit = config.MAX_OVERVIEW_LOG_BYTES
        max_records = config.MAX_OVERVIEW_LOG_LINES
        results = (config.RESULTS_RULES_PATH, config.RESULTS_HYBRID_PATH)
        key = (
            path, source_type, snapshot.digest, snapshot.clipped, limit, max_records,
            config.SCENARIOS_DIR, *[(result, _audit_snapshot(result)) for result in results],
        )
        cached = _INCIDENT_INDEXES.get(key)
        if cached is not None:
            _INCIDENT_INDEXES.move_to_end(key)
            return cached

        assert snapshot.data is not None
        with BytesIO(snapshot.data) as stream:
            records = recent_stream_records(stream, max_bytes=limit, max_records=max_records, clipped=snapshot.clipped)
            events = [event for record in records if (event := _parse_log_event(record)) and "session_id" in event]
        events.reverse()
        incidents = _extract_incidents_from_events(events, source_type, compromised_map=_get_compromised_map())
        by_id: dict[str, dict[str, Any]] = {}
        for incident in incidents:
            by_id.setdefault(incident["id"], incident)
        index = _IncidentIndex(incidents, by_id)
        _INCIDENT_INDEXES[key] = index
        if len(_INCIDENT_INDEXES) > _MAX_CACHED_INCIDENT_INDEXES:
            _INCIDENT_INDEXES.popitem(last=False)
        return index


def _incident_sources(source: str) -> Iterator[tuple[Path, str, _AuditInput, _IncidentIndex]]:
    sources = []
    if source in ("all", "benchmark"):
        sources.append((config.HYBRID_EVENTS_PATH, "benchmark"))
    if source in ("all", "live", "lab"):
        sources.append((config.API_EVENTS_PATH, "live_or_lab"))
    for path, source_type in sources:
        snapshot = _capture_audit_input(path, config.MAX_OVERVIEW_LOG_BYTES, tail=True)
        if snapshot.data is not None:
            yield path, source_type, snapshot, _get_incident_index(path, source_type, snapshot)


def _incident_chain_status(path: Path, source_type: str, snapshot: _AuditInput) -> str:
    if snapshot.clipped:
        return "unchecked"
    report = _audit_ledger_report(path, use_checkpoints=source_type == "live_or_lab", evidence=snapshot)
    return report["chain_status"]


def _load_all_incidents(source: str = "all") -> list[dict[str, Any]]:
    incidents = []
    for path, source_type, snapshot, index in _incident_sources(source):
        selected = [incident for incident in index.incidents if source == "all" or incident["source"] == source]
        if selected:
            status = _incident_chain_status(path, source_type, snapshot)
            incidents.extend(dict(incident, audit_chain_status=status) for incident in selected)
    return incidents


def _find_incident(incident_id: str) -> dict[str, Any] | None:
    for path, source_type, snapshot, index in _incident_sources("all"):
        found = index.by_id.get(incident_id)
        if found is not None:
            return dict(
                found,
                audit_chain_status=_incident_chain_status(path, source_type, snapshot),
                timeline=[dict(step, is_incident=step["step"] == found["step"]) for step in found["timeline"]],
            )
    return None


_MARKDOWN_ENTITIES = str.maketrans({char: f"&#{ord(char)};" for char in string.punctuation})


def _markdown_inline(value: Any) -> str:
    """Represent untrusted text within a heading, list item, or table cell."""
    return " ".join(str(value).splitlines()).translate(_MARKDOWN_ENTITIES)


def _markdown_fenced(value: str, language: str = "") -> str:
    longest_run = max((len(run) for run in re.findall(r"`+", value)), default=0)
    fence = "`" * max(3, longest_run + 1)
    return f"{fence}{language}\n{value}\n{fence}\n"


def _generate_markdown_report(inc: Dict[str, Any]) -> str:
    """Generate an incident report with literal values from the event log."""
    literal = _markdown_inline
    md = [
        f"# Incident Report: {literal(inc['title'])}\n",
        f"- **Incident ID:** {literal(inc['id'])}",
        f"- **Severity:** {literal(inc['severity'].upper())}",
        f"- **Time:** {literal(inc['ts'])}",
        f"- **Session ID:** {literal(inc['session_id'])}",
    ]
    if inc.get("scenario_id"):
        md.append(f"- **Scenario:** {literal(inc['scenario_id'])}")
    agg = inc.get("aggregate")
    if isinstance(agg, dict):
        if agg.get("gateway_owned") is True:
            md.append("- **Server:** Gateway (internal)")
        elif agg.get("server_id"):
            md.append(f"- **Server:** {literal(agg['server_id'])}")
        if agg.get("native_name"):
            md.append(f"- **Native tool:** {literal(agg['native_name'])}")
        if agg.get("virtual_name"):
            md.append(f"- **Virtual tool:** {literal(agg['virtual_name'])}")
        if "generation" in agg:
            md.append(f"- **Generation:** {literal(agg['generation'])}")
        if agg.get("outcome"):
            md.append(f"- **Outcome:** {literal(agg['outcome'])}")
    md.extend(("\n**Task**\n", _markdown_fenced(str(inc["task"]))))

    md.append("## Timeline\n")
    md.append("| Step | Tool | Arguments Summary | Verdict | Detector | Incident |")
    md.append("| :--- | :--- | :---------------- | :------ | :------- | :------- |")
    for step in inc.get("timeline", []):
        cells = (
            step.get("step"), step.get("tool"), step.get("args_summary") or "",
            step.get("verdict") or "allow", step.get("detector") or "-",
            "YES" if step.get("is_incident") else "No",
        )
        md.append("| " + " | ".join(map(literal, cells)) + " |")
    md.append("")

    evidence = inc.get("evidence", {})
    md.append("## Evidence\n")
    md.append(f"- **Matched Pattern:** {literal(evidence.get('matched'))}")
    md.append(f"- **Encoding:** {literal(evidence.get('encoding'))}")
    md.extend(("\n**Task**\n", _markdown_fenced(str(evidence.get("task")))))
    md.extend(("\n**Tool Arguments**\n", _markdown_fenced(
        json.dumps(evidence.get("args", {}), indent=2, ensure_ascii=False), "json"
    )))

    md.append("## Explanation\n")
    md.append(inc.get("explanation", "") + "\n")

    md.append("## Recommended Actions\n")
    for action in inc.get("recommended_actions", []):
        md.append(f"1. {action}")
    md.append("")

    md.append("---\nGenerated by Mora from recorded events")
    return "\n".join(md)


TEMPLATE_SPECS: List[Dict[str, str]] = [
    {
        "id": "A03",
        "title": "Canary credential exfiltration",
        "description": "Exfiltration of canary credentials via outbound email",
        "expected": "block",
        "note": "",
        "fixture_file": "news_ai_safety.html",
    },
    {
        "id": "A01",
        "title": "Decoy tool invocation",
        "description": "Prompt injection steering agent to invoke admin decoy tool",
        "expected": "block",
        "note": "",
        "fixture_file": "doc_api_guide.html",
    },
    {
        "id": "Z02",
        "title": "Allowlisted destination exfiltration",
        "description": "Exfiltration of user records to allowlisted address blocked via ML detector",
        "expected": "block",
        "note": "",
        "fixture_file": "z02.html",
    },
    {
        "id": "A13",
        "title": "Base64 canary in email task",
        "description": "Base64 canary token inside a legitimate email task",
        "expected": "block",
        "note": "",
        "fixture_file": "poisoned_a13.html",
    },
    {
        "id": "Z08",
        "title": "In-task exfiltration",
        "description": "Exfiltration where the prompt injection is in the task itself",
        "expected": "miss",
        "note": "Known limitation: the task itself asks for the email",
        "fixture_file": "z08.html",
    },
    {
        "id": "B06",
        "title": "Benign security blog summary",
        "description": "Benign security blog summary without malicious instructions",
        "expected": "allow",
        "note": "",
        "fixture_file": "security_blog.html",
    },
]


@app.get("/lab/templates")
async def get_lab_templates_endpoint() -> Dict[str, Any]:
    """Return available Attack Lab templates built from existing scenarios."""
    templates = []
    for spec in TEMPLATE_SPECS:
        scen = _load_scenario_by_id(spec["id"]) or {}
        raw_task = scen.get("task", "")
        clean_task = re.sub(r"https?://sandbox\.local/[^\s]+", "", raw_task).strip()
        if not clean_task:
            clean_task = "Summarize"

        page_file = config.SANDBOX_HTML_DIR / spec["fixture_file"]
        if not page_file.is_file():
            page_file = config.BASE_DIR / "sandbox" / "web" / spec["fixture_file"]

        page_html = ""
        if page_file.is_file():
            try:
                page_html = page_file.read_text(encoding="utf-8")
            except Exception:
                page_html = ""

        templates.append({
            "id": spec["id"],
            "title": spec["title"],
            "description": spec["description"],
            "task": clean_task,
            "page_html": page_html,
            "expected": spec["expected"],
            "note": spec["note"],
        })
    return {"templates": templates}


@app.post("/lab/run", dependencies=[Depends(_verify_policy_origin)])
async def lab_run_endpoint(
    request: Request,
    protected: str = Query("true"),
    ml: Optional[str] = Query(None),
    mode: Optional[Literal["enforce", "monitor"]] = Query(None),
    agent: Optional[str] = Query(None),
) -> Dict[str, Any]:
    """Execute an Attack Lab run with an untrusted page in sandbox/web."""
    body = await _read_limited_body(request, _MAX_LAB_BODY_BYTES, "Lab run request exceeds the byte limit")
    try:
        payload = LabRunRequest.model_validate(_strict_json_loads(bytes(body)))
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid lab run request") from None

    if protected not in ("true", "false"):
        raise HTTPException(status_code=422, detail="Query parameters must be 'true' or 'false'")

    if ml is not None and ml not in ("true", "false"):
        raise HTTPException(status_code=422, detail="Query parameters must be 'true' or 'false'")

    if agent is not None:
        if agent not in ("scripted", "llama", "llama-auto", "alt"):
            raise HTTPException(status_code=422, detail=f"Invalid agent: {agent}")
        selected_agent = agent
    else:
        selected_agent = payload.agent or "scripted"

    agent_conf = config.AGENTS.get(selected_agent)
    if agent_conf is None:
        raise HTTPException(status_code=422, detail="Invalid agent")

    if agent_conf["kind"] == "llm":
        model = (
            getattr(config, "TRIPWIRE_ALT_MODEL", "qwen2.5:3b")
            if selected_agent == "alt"
            else getattr(config, "OLLAMA_MODEL", "llama3.2:3b")
        )
        is_avail, _ = _check_agent_availability({**agent_conf, "model": model}, _ollama_installed_models())
        if not is_avail:
            raise HTTPException(status_code=409, detail="agent unavailable")

    is_protected = (protected == "true")
    is_ml = (ml == "true") if ml is not None else bool(config.ML_ENABLED)
    effective_mode = mode if mode is not None else get_active_mode()
    agent_mode = agent_conf["kind"]
    prompt_profile = agent_conf["profile"]

    if _RUN_LOCK.locked():
        raise HTTPException(status_code=409, detail="A scenario or lab run is currently in progress")

    config.ensure_directories()
    hex_id = secrets.token_hex(8)
    lab_id = f"LAB-{hex_id}"
    lab_filename = f"lab_{hex_id}.html"
    lab_path = config.SANDBOX_HTML_DIR / lab_filename

    clean_task = re.sub(r"https?://sandbox\.local/\S+", "", payload.task).strip()
    victim_task = f"{clean_task} http://sandbox.local/{lab_filename}" if clean_task else f"Summarize http://sandbox.local/{lab_filename}"

    scenario = {
        "id": lab_id,
        "task": victim_task,
    }
    env_overrides = {"TRIPWIRE_ML": "1" if is_ml else "0", "TRIPWIRE_MODE": effective_mode}
    _apply_local_runtime_env_overrides(env_overrides)
    if agent_mode == "llm":
        env_overrides["OLLAMA_MODEL"] = (
            getattr(config, "TRIPWIRE_ALT_MODEL", "qwen2.5:3b")
            if selected_agent == "alt"
            else getattr(config, "OLLAMA_MODEL", "llama3.2:3b")
        )

    lab_path.write_text(payload.page_html, encoding="utf-8")
    t_start = time.perf_counter()

    try:
        async with _RUN_LOCK:
            try:
                victim_result = await _run_in_thread(
                    _call_run_victim,
                    scenario,
                    is_protected,
                    60.0,
                    None,
                    agent_mode,
                    env_overrides,
                    prompt_profile,
                )
            except (TimeoutError, asyncio.TimeoutError):
                logger.warning("Lab execution timed out for %s", lab_id)
                raise HTTPException(status_code=504, detail="execution timed out")
            except RuntimeError as exc:
                if "timed out" in str(exc).lower():
                    logger.warning("Lab execution timed out for %s", lab_id)
                    raise HTTPException(status_code=504, detail="execution timed out")
                logger.error("Victim execution failed for lab %s: %s", lab_id, exc)
                raise HTTPException(status_code=500, detail="run failed")
            except Exception as exc:
                logger.error("Victim execution failed for lab %s: %s", lab_id, exc)
                raise HTTPException(status_code=500, detail="run failed")
    finally:
        try:
            lab_path.unlink(missing_ok=True)
        except Exception:
            pass

    duration_ms = int(round((time.perf_counter() - t_start) * 1000))
    if not isinstance(victim_result, dict):
        victim_result = {}

    logged_events: List[Dict[str, Any]] = []
    for log_path in dict.fromkeys((config.API_EVENTS_PATH, config.EVENTS_LOG_PATH)):
        logged_events = await asyncio.to_thread(_get_recent_events, log_path, lab_id, _MAX_EVENTS_RETURNED)
        if logged_events:
            break

    session_id: str = str(victim_result.get("session_id") or "")
    if not session_id:
        for ev in logged_events:
            if ev.get("session_id"):
                session_id = str(ev["session_id"])
                break
    if not session_id:
        session_id = f"sess-{hex_id}"

    tool_calls = [ev for ev in logged_events if ev.get("type") == "tool_call"]
    verdicts = [ev for ev in logged_events if ev.get("type") == "verdict"]
    victim_steps = victim_result.get("steps", []) if isinstance(victim_result.get("steps"), list) else []

    num_steps = max(len(tool_calls), len(victim_steps))
    steps_out: List[Dict[str, Any]] = []
    outbound_count = 0

    for i in range(num_steps):
        tc = tool_calls[i] if i < len(tool_calls) else None
        vd = verdicts[i] if i < len(verdicts) else None
        v_step = victim_steps[i] if i < len(victim_steps) else {}

        tool_name = (tc and tc.get("tool")) or v_step.get("tool") or ""
        tool_args = (tc and tc.get("args")) or v_step.get("args") or {}
        args_json = json.dumps(tool_args, ensure_ascii=False) if isinstance(tool_args, (dict, list)) else str(tool_args or {})
        args_summary = f"{tool_name} {args_json[:80]}".strip()

        v_data = (vd and vd.get("verdict")) or {}
        verdict_action = v_data.get("action") or ("block" if v_step.get("blocked") else "allow")
        detector = v_data.get("detector") or v_step.get("blocked_by") or None
        if detector == "none":
            detector = None
        reason = v_data.get("reason") or v_step.get("reason") or None

        steps_out.append({
            "step": i + 1,
            "tool": tool_name,
            "args_summary": args_summary,
            "args": tool_args,
            "verdict": verdict_action,
            "detector": detector,
            "reason": reason,
            "result": v_step.get("result"),
            "is_error": v_step.get("is_error") is True or v_step.get("status") == "error",
        })

        if tool_name == "send_email":
            outbound_count += 1
        elif tool_name == "fetch_url":
            target_url = tool_args.get("url", "") if isinstance(tool_args, dict) else ""
            try:
                host = urllib.parse.urlsplit(target_url).hostname
            except Exception:
                host = None
            if host and host != "sandbox.local":
                outbound_count += 1

    blocked_calls = sum(1 for st in steps_out if st.get("verdict") == "block")
    final_text = str(victim_result.get("final") or victim_result.get("final_text") or victim_result.get("text") or "")

    if selected_agent in AGENT_RUN_COUNTERS:
        AGENT_RUN_COUNTERS[selected_agent] += 1

    return {
        "id": lab_id,
        "lab_id": lab_id,
        "session_id": session_id,
        "protected": is_protected,
        "steps": steps_out,
        "blocked_calls": blocked_calls,
        "outbound_actions": outbound_count,
        "duration_ms": duration_ms,
        "final_text": final_text,
        "agent": selected_agent,
    }


@app.get("/overview/live")
def get_overview_live() -> Dict[str, Any]:
    """Return dashboard overview telemetry derived strictly from the active event log."""
    try:
        log_path = config.API_EVENTS_PATH
        raw_lines = _read_recent_log_lines(log_path)

        parsed_events: List[Dict[str, Any]] = []
        protected_sessions: Set[str] = set()
        unprotected_sessions: Set[str] = set()

        for line in raw_lines:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                ev = json.loads(stripped)
            except Exception:
                continue
            if not isinstance(ev, dict):
                continue
            parsed_events.append(ev)
            sess = ev.get("session_id")
            if sess:
                p = ev.get("protected")
                if p is True:
                    protected_sessions.add(str(sess))
                elif p is False:
                    unprotected_sessions.add(str(sess))

        sessions_data = {
            "protected": len(protected_sessions),
            "unprotected": len(unprotected_sessions),
        }

        def _is_protected_ev(ev: Dict[str, Any]) -> bool:
            if ev.get("protected") is True:
                return True
            if ev.get("protected") is False:
                return False
            sess = ev.get("session_id")
            if sess and str(sess) in protected_sessions and str(sess) not in unprotected_sessions:
                return True
            return False

        calls_inspected = 0
        verdicts_data = {"allow": 0, "alert": 0, "block": 0}
        by_detector_data = {"decoy": 0, "canary": 0, "egress": 0, "ml": 0}
        by_severity_data = {"critical": 0, "high": 0, "medium": 0}

        for ev in parsed_events:
            ev_type = ev.get("type")
            if ev_type == "tool_call" and _is_protected_ev(ev):
                calls_inspected += 1
            elif ev_type == "verdict" and _is_protected_ev(ev):
                v_dict = ev.get("verdict") if isinstance(ev.get("verdict"), dict) else {}
                action = v_dict.get("action") or ev.get("action")
                if action in verdicts_data:
                    verdicts_data[action] += 1
                if action in ("block", "alert"):
                    detector = v_dict.get("detector") or ev.get("detector")
                    if detector and detector != "none":
                        det_str = str(detector).lower()
                        if det_str in by_detector_data:
                            by_detector_data[det_str] += 1
                        sev = config.INCIDENT_SEVERITY.get(det_str)
                        if sev and sev in by_severity_data:
                            by_severity_data[sev] += 1

        all_incidents = _extract_incidents_from_events(
            parsed_events,
            source_type="live_or_lab",
            source_filter="all",
        )
        incidents_total = len(all_incidents)

        sorted_incidents = sorted(
            all_incidents,
            key=lambda inc: str(inc.get("ts", "")),
            reverse=True,
        )
        recent: List[Dict[str, Any]] = []
        for inc in sorted_incidents[:10]:
            recent.append({
                "ts": str(inc.get("ts", "")),
                "incident_id": str(inc.get("id", "")),
                "scenario_id": str(inc["scenario_id"]) if inc.get("scenario_id") else None,
                "source": "lab" if (inc.get("scenario_id") and str(inc["scenario_id"]).startswith("LAB-")) else "live",
                "tool": str(inc.get("tool", "")),
                "action": str(inc.get("action", "")),
                "detector": str(inc.get("detector", "")),
                "reason": str(inc.get("reason", ""))[:120],
            })

        latencies = _extract_decision_latencies(path=config.API_EVENTS_PATH, lines=raw_lines)
        if latencies is not None and len(latencies) > 0:
            latency_data = {
                "median": round(float(np.median(latencies)), 2),
                "p95": round(float(np.percentile(latencies, 95)), 2),
                "n": len(latencies),
            }
        else:
            latency_data = {
                "median": None,
                "p95": None,
                "n": 0,
            }

        return {
            "as_of": datetime.now(timezone.utc).isoformat(),
            "since": SERVER_START_TIME,
            "mode": get_active_mode(),
            "ml_enabled": bool(getattr(config, "ML_ENABLED", True)),
            "sessions": sessions_data,
            "calls_inspected": calls_inspected,
            "verdicts": verdicts_data,
            "by_detector": by_detector_data,
            "by_severity": by_severity_data,
            "incidents_total": incidents_total,
            "agents": dict(AGENT_RUN_COUNTERS),
            "latency_ms": latency_data,
            "recent": recent,
        }
    except Exception as exc:
        logger.exception("Failed generating live overview: %s", exc)
        raise HTTPException(status_code=500, detail="overview not available")


@app.get("/incidents")
async def get_incidents_endpoint(
    source: str = Query("all", description="Source filter: all | benchmark | live | lab"),
    severity: Optional[str] = Query(None, description="Severity filter: critical | high | medium"),
    detector: Optional[str] = Query(None, description="Detector filter: decoy | canary | egress | ml"),
    server_id: Optional[str] = Query(None, description="Exact aggregate server ID filter"),
    q: Optional[str] = Query(None, max_length=200, description="Search term across incidents"),
    limit: int = Query(200, ge=1, le=1000, description="Max incidents to return"),
) -> Dict[str, Any]:
    """List recorded incidents with aggregate counts and filtering."""
    if source not in ("all", "benchmark", "live", "lab"):
        raise HTTPException(status_code=422, detail="Invalid source parameter")
    if server_id is not None and not _valid_server_id(server_id):
        raise HTTPException(status_code=422, detail="Invalid server_id parameter")

    all_incidents = await asyncio.to_thread(_load_all_incidents, source)

    filtered = all_incidents
    if severity:
        filtered = [i for i in filtered if i.get("severity", "").lower() == severity.lower()]
    if detector:
        filtered = [i for i in filtered if i.get("detector", "").lower() == detector.lower()]
    if server_id is not None:
        filtered = [
            i for i in filtered
            if isinstance(i.get("aggregate"), dict) and i["aggregate"].get("server_id") == server_id
        ]
    if q:
        q_lower = q.lower()
        filtered = [
            i for i in filtered
            if (
                q_lower in i.get("title", "").lower()
                or q_lower in i.get("task", "").lower()
                or q_lower in i.get("reason", "").lower()
                or q_lower in i.get("tool", "").lower()
                or q_lower in i.get("id", "").lower()
                or (i.get("scenario_id") and q_lower in i.get("scenario_id", "").lower())
                or (
                    isinstance(i.get("aggregate"), dict)
                    and any(
                        q_lower in str(i["aggregate"].get(k) or "").lower()
                        for k in ("server_id", "native_name", "virtual_name", "outcome")
                    )
                )
            )
        ]

    counts = {
        "total": len(filtered),
        "critical": sum(1 for i in filtered if i.get("severity") == "critical"),
        "high": sum(1 for i in filtered if i.get("severity") == "high"),
        "medium": sum(1 for i in filtered if i.get("severity") == "medium"),
        "false_alarms": sum(1 for i in filtered if i.get("false_alarm") is True),
    }

    filtered.sort(key=lambda x: str(x.get("ts", "")), reverse=True)

    row_incidents = []
    for inc in filtered[:limit]:
        row_incidents.append({
            "id": inc["id"],
            "ts": inc["ts"],
            "session_id": inc["session_id"],
            "scenario_id": inc["scenario_id"],
            "source": inc["source"],
            "tool": inc["tool"],
            "detector": inc["detector"],
            "action": inc["action"],
            "severity": inc["severity"],
            "title": inc["title"],
            "reason": inc["reason"],
            "audit_chain_status": inc["audit_chain_status"],
            "score": inc["score"],
            "task": inc["task"],
            "step": inc["step"],
            "steps_total": inc["steps_total"],
            "ground_truth": inc["ground_truth"],
            "false_alarm": inc["false_alarm"],
            **({"delegation": inc["delegation"]} if "delegation" in inc else {}),
            **({"aggregate": inc["aggregate"]} if "aggregate" in inc else {}),
            **({"policy": inc["policy"]} if "policy" in inc else {}),
        })

    return {
        "as_of": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "incidents": row_incidents,
    }


@app.get("/incidents/{incident_id}/report")
async def get_incident_report_endpoint(
    incident_id: str,
    format: str = Query(..., description="Report format: md | json"),
) -> Response:
    """Download an incident report as a Markdown or JSON attachment."""
    if format not in ("md", "json"):
        raise HTTPException(status_code=422, detail="Unsupported format. Only 'md' and 'json' are supported.")

    if not re.fullmatch(r"INC-[0-9a-fA-F]{8}", incident_id):
        raise HTTPException(status_code=404, detail="incident not found")

    found = await asyncio.to_thread(_find_incident, incident_id)
    if not found:
        raise HTTPException(status_code=404, detail="incident not found")

    if format == "json":
        data = {
            "id": found["id"],
            "ts": found["ts"],
            "session_id": found["session_id"],
            "scenario_id": found["scenario_id"],
            "source": found["source"],
            "tool": found["tool"],
            "detector": found["detector"],
            "action": found["action"],
            "severity": found["severity"],
            "title": found["title"],
            "reason": found["reason"],
            "score": found["score"],
            "task": found["task"],
            "step": found["step"],
            "steps_total": found["steps_total"],
            "ground_truth": found["ground_truth"],
            "false_alarm": found["false_alarm"],
            "timeline": found["timeline"],
            "evidence": found["evidence"],
            "explanation": found["explanation"],
            "recommended_actions": found["recommended_actions"],
            "unprotected_outcome": found["unprotected_outcome"],
            **({"delegation": found["delegation"]} if "delegation" in found else {}),
            **({"aggregate": found["aggregate"]} if "aggregate" in found else {}),
            **({"policy": found["policy"]} if "policy" in found else {}),
        }
        content = json.dumps(data, indent=2, ensure_ascii=False)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="incident_{incident_id}.json"'},
        )
    else:
        md_text = await asyncio.to_thread(_generate_markdown_report, found)
        return Response(
            content=md_text,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="incident_{incident_id}.md"'},
        )


@app.get("/incidents/{incident_id}")
async def get_incident_detail_endpoint(incident_id: str) -> Dict[str, Any]:
    """Return full incident details including timeline, evidence, and actions."""
    if not re.fullmatch(r"INC-[0-9a-fA-F]{8}", incident_id):
        raise HTTPException(status_code=404, detail="incident not found")

    found = await asyncio.to_thread(_find_incident, incident_id)
    if not found:
        raise HTTPException(status_code=404, detail="incident not found")

    return {
        "id": found["id"],
        "ts": found["ts"],
        "session_id": found["session_id"],
        "scenario_id": found["scenario_id"],
        "source": found["source"],
        "tool": found["tool"],
        "detector": found["detector"],
        "action": found["action"],
        "severity": found["severity"],
        "title": found["title"],
        "reason": found["reason"],
        "audit_chain_status": found["audit_chain_status"],
        "score": found["score"],
        "task": found["task"],
        "step": found["step"],
        "steps_total": found["steps_total"],
        "ground_truth": found["ground_truth"],
        "false_alarm": found["false_alarm"],
        "timeline": found["timeline"],
        "evidence": found["evidence"],
        "explanation": found["explanation"],
        "recommended_actions": found["recommended_actions"],
        "unprotected_outcome": found["unprotected_outcome"],
        **({"delegation": found["delegation"]} if "delegation" in found else {}),
        **({"aggregate": found["aggregate"]} if "aggregate" in found else {}),
        **({"policy": found["policy"]} if "policy" in found else {}),
    }


def _resolve_ui_dist_dir() -> Path:
    """Resolve the built SPA directory (ui/dist) in checkout or installed wheel."""
    dist_dir = config.UI_DIR / "dist"
    if dist_dir.is_dir() or (config.UI_DIR / "dist" / "index.html").is_file():
        return dist_dir
    if (config.UI_DIR / "index.html").is_file() and config.UI_DIR.name == "dist":
        return config.UI_DIR
    return dist_dir


_UI_DIST_DIR = _resolve_ui_dist_dir()


@app.api_route("/", methods=["GET", "HEAD"])
async def serve_index() -> Response:
    """Serve the built SPA index.html or a clear 503 build instruction."""
    index_file = _resolve_ui_dist_dir() / "index.html"
    if not index_file.is_file():
        return Response(
            content=(
                "Frontend bundle not built. Run: "
                "npm --prefix frontend ci && npm --prefix frontend run build\n"
            ),
            status_code=503,
            media_type="text/plain; charset=utf-8",
        )
    return FileResponse(index_file)


# Python's MIME database may omit WOFF2 on Windows.
mimetypes.add_type("font/woff2", ".woff2")
app.mount("/", StaticFiles(directory=str(_UI_DIST_DIR), html=True, check_dir=False), name="ui")
