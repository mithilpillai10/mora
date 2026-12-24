"""Local desktop-style launcher for the Mora Workbench."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
import copy
from dataclasses import dataclass
import logging
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
from typing import Any, Literal
import webbrowser

import uvicorn
import uvicorn.config

from tripwire.downstream_env import checkpoint_credentials, redact_diagnostics

UI_HOST: str = "127.0.0.1"
UI_PORT: int = 8000
UI_URL: str = f"http://{UI_HOST}:{UI_PORT}/"
GRACEFUL_SHUTDOWN_TIMEOUT_S: int = 5
LAUNCHER_THREAD_JOIN_TIMEOUT_S: float = 0.5

BrowserCandidateKind = Literal["edge", "chrome"]
LaunchMethod = Literal["edge", "chrome", "webbrowser", "manual", "cancelled"]

_WINDOWS_BROWSER_SPECS: tuple[tuple[BrowserCandidateKind, tuple[tuple[str, str], ...]], ...] = (
    (
        "edge",
        (
            ("PROGRAMFILES(X86)", r"Microsoft\Edge\Application\msedge.exe"),
            ("PROGRAMFILES", r"Microsoft\Edge\Application\msedge.exe"),
            ("LOCALAPPDATA", r"Microsoft\Edge\Application\msedge.exe"),
        ),
    ),
    (
        "chrome",
        (
            ("PROGRAMFILES", r"Google\Chrome\Application\chrome.exe"),
            ("PROGRAMFILES(X86)", r"Google\Chrome\Application\chrome.exe"),
            ("LOCALAPPDATA", r"Google\Chrome\Application\chrome.exe"),
        ),
    ),
)


class UiBuildMissingError(RuntimeError):
    """Raised when the built Workbench frontend bundle is unavailable."""


@dataclass(frozen=True)
class BrowserCandidate:
    """Trusted installed browser executable candidate for app mode."""

    kind: BrowserCandidateKind
    path: Path


@dataclass(frozen=True)
class LaunchResult:
    """Outcome of attempting to open the Workbench in a browser."""

    method: LaunchMethod
    target: str | None
    ok: bool


def validate_ui_dist(resolve_dist_dir: Callable[[], Path] | None = None) -> Path:
    """Validate that the built Workbench index.html exists without building it."""
    if resolve_dist_dir is None:
        from api.main import _resolve_ui_dist_dir

        resolve_dist_dir = _resolve_ui_dist_dir

    dist_dir = Path(resolve_dist_dir())
    index_file = dist_dir / "index.html"
    if not index_file.is_file():
        raise UiBuildMissingError(
            f"Workbench frontend bundle not found at {index_file}. "
            "Build it first with: npm --prefix frontend ci && npm --prefix frontend run build"
        )
    return dist_dir


def discover_app_browsers(
    *,
    platform: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[BrowserCandidate]:
    """Discover trusted Windows Edge then Chrome executables by absolute path."""
    active_platform = sys.platform if platform is None else platform
    if active_platform != "win32":
        return []

    source_env = os.environ if env is None else env
    candidates: list[BrowserCandidate] = []
    seen: set[str] = set()

    for kind, specs in _WINDOWS_BROWSER_SPECS:
        for env_var, relative_exe in specs:
            base_raw = source_env.get(env_var, "")
            if not base_raw:
                continue
            base_path = Path(base_raw)
            if not base_path.is_absolute() or ".." in base_path.parts:
                continue
            exe_path = base_path / relative_exe
            if not exe_path.is_absolute():
                continue
            norm_key = os.path.normcase(str(exe_path))
            if norm_key in seen:
                continue
            try:
                if exe_path.is_file() and not exe_path.is_symlink():
                    seen.add(norm_key)
                    candidates.append(BrowserCandidate(kind=kind, path=exe_path))
            except OSError:
                continue

    return candidates


def build_app_argv(executable: Path, url: str = UI_URL) -> list[str]:
    """Build exact argv for browser app mode without profile or unsafe flags."""
    if not executable.is_absolute():
        raise ValueError("Browser executable path must be absolute")
    return [str(executable), f"--app={url}"]


def _launch_diagnostics_secrets() -> frozenset[str]:
    secrets = set(checkpoint_credentials())
    token = os.getenv("TRIPWIRE_API_TOKEN", "").strip()
    if token:
        secrets.add(token)
    try:
        import config

        cfg_token = str(getattr(config, "API_TOKEN", "") or "").strip()
        if cfg_token:
            secrets.add(cfg_token)
    except Exception:
        pass
    return frozenset(secrets)


def launch_browser_app(
    url: str = UI_URL,
    *,
    candidates: Sequence[BrowserCandidate] | None = None,
    popen: Callable[..., Any] = subprocess.Popen,
    open_fallback: Callable[[str], bool] = webbrowser.open,
    cancel_event: threading.Event | None = None,
    stream: Any = None,
) -> LaunchResult:
    """Launch Edge/Chrome in app mode, falling back to webbrowser then manual URL."""
    out = sys.stdout if stream is None else stream
    secrets = _launch_diagnostics_secrets()

    def _cancelled() -> bool:
        return cancel_event is not None and cancel_event.is_set()

    if _cancelled():
        return LaunchResult(method="cancelled", target=None, ok=False)

    resolved_candidates = list(discover_app_browsers() if candidates is None else candidates)
    for candidate in resolved_candidates:
        if _cancelled():
            return LaunchResult(method="cancelled", target=None, ok=False)
        try:
            argv = build_app_argv(candidate.path, url)
            popen(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return LaunchResult(method=candidate.kind, target=str(candidate.path), ok=True)
        except (OSError, ValueError, subprocess.SubprocessError):
            continue

    if _cancelled():
        return LaunchResult(method="cancelled", target=None, ok=False)

    try:
        opened = bool(open_fallback(url))
    except Exception:
        opened = False

    if opened:
        return LaunchResult(method="webbrowser", target=url, ok=True)

    out.write(
        redact_diagnostics(
            f"Could not open a browser automatically. Open {url} manually.\n",
            secrets,
        )
    )
    out.flush()
    return LaunchResult(method="manual", target=None, ok=False)


def _bind_exclusive_loopback_socket(host: str = UI_HOST, port: int = UI_PORT) -> socket.socket:
    """Bind a single loopback listening socket exclusively before startup."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((host, port))
        sock.listen(2048)
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise


class _WorkbenchServer(uvicorn.Server):
    """Uvicorn server subclass that triggers a callback only after startup completes."""

    def __init__(
        self,
        config: uvicorn.Config,
        *,
        on_ready: Callable[[], None] | None = None,
    ) -> None:
        super().__init__(config)
        self._on_ready = on_ready
        self._ready_fired = False
        self._ready_lock = threading.Lock()

    def _fire_ready_once(self) -> None:
        if self._on_ready is None:
            return
        with self._ready_lock:
            if self._ready_fired:
                return
            self._ready_fired = True
        self._on_ready()

    async def startup(self, sockets: list[socket.socket] | None = None) -> None:
        await super().startup(sockets=sockets)
        if self.started and not self.should_exit:
            self._fire_ready_once()


_REQUEST_TARGET_RE = re.compile(r'((?:WebSocket|[A-Z]+)\s+[^\s"?#]+)[?#][^\s"]*')
_WS_LOG_PREFIX = '%s - "WebSocket %s"'
_HTTP_ACCESS_LOG_FMT = '%s - "%s %s HTTP/%s" %d'


def _strip_request_target_query(target: str) -> str:
    """Remove query string and fragment from a logged HTTP or WebSocket request target."""
    q_idx = target.find("?")
    h_idx = target.find("#")
    if q_idx == -1 and h_idx == -1:
        return target
    if q_idx == -1:
        return target[:h_idx]
    if h_idx == -1:
        return target[:q_idx]
    return target[: min(q_idx, h_idx)]


class _StripQueryStringFilter(logging.Filter):
    """Launcher-scoped filter removing query strings from Uvicorn request logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.msg
        args = record.args

        if isinstance(msg, str) and isinstance(args, tuple):
            if msg == _HTTP_ACCESS_LOG_FMT and len(args) >= 3 and isinstance(args[2], str):
                cleaned = _strip_request_target_query(args[2])
                if cleaned != args[2]:
                    record.args = args[:2] + (cleaned,) + args[3:]
                return True
            if msg.startswith(_WS_LOG_PREFIX) and len(args) >= 2 and isinstance(args[1], str):
                cleaned = _strip_request_target_query(args[1])
                if cleaned != args[1]:
                    record.args = args[:1] + (cleaned,) + args[2:]
                return True

        if isinstance(msg, str) and not args:
            if _REQUEST_TARGET_RE.search(msg):
                record.msg = _REQUEST_TARGET_RE.sub(r"\1", msg)
            return True

        if isinstance(msg, str) and args:
            try:
                formatted = record.getMessage()
            except (TypeError, ValueError):
                formatted = ""
            if formatted and _REQUEST_TARGET_RE.search(formatted):
                record.msg = _REQUEST_TARGET_RE.sub(r"\1", formatted)
                record.args = ()
            elif isinstance(args, tuple):
                updated = False
                new_args = []
                for item in args:
                    if isinstance(item, str) and _REQUEST_TARGET_RE.search(item):
                        new_args.append(_REQUEST_TARGET_RE.sub(r"\1", item))
                        updated = True
                    else:
                        new_args.append(item)
                if updated:
                    record.args = tuple(new_args)

        return True


def _build_uvicorn_log_config() -> dict[str, Any]:
    """Return an isolated copy of Uvicorn's logging config with query stripping enabled."""
    log_config = copy.deepcopy(uvicorn.config.LOGGING_CONFIG)
    filters = log_config.setdefault("filters", {})
    filters["strip_query"] = {"()": _StripQueryStringFilter}
    loggers = log_config.get("loggers", {})
    for logger_name in ("uvicorn.error", "uvicorn.access"):
        logger_cfg = loggers.get(logger_name)
        if isinstance(logger_cfg, dict):
            attached = list(logger_cfg.get("filters", ()))
            if "strip_query" not in attached:
                attached.append("strip_query")
            logger_cfg["filters"] = attached
    return log_config


def _build_uvicorn_config(app: Any) -> uvicorn.Config:
    return uvicorn.Config(
        app,
        host=UI_HOST,
        port=UI_PORT,
        workers=1,
        reload=False,
        log_level="info",
        log_config=_build_uvicorn_log_config(),
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_TIMEOUT_S,
    )


def run_ui(
    *,
    open_app: bool = False,
    resolve_dist_dir: Callable[[], Path] | None = None,
    bind_socket: Callable[[str, int], socket.socket] = _bind_exclusive_loopback_socket,
    app: Any | None = None,
    launch_fn: Callable[..., LaunchResult] = launch_browser_app,
    server_factory: Callable[..., uvicorn.Server] | None = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Validate assets, bind 127.0.0.1:8000, serve Workbench, and optionally open app mode."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    secrets = _launch_diagnostics_secrets()

    try:
        validate_ui_dist(resolve_dist_dir)
    except UiBuildMissingError as exc:
        err.write(redact_diagnostics(f"UI error: {exc}\n", secrets))
        err.flush()
        return 2

    if app is None:
        import api.main as api_main

        app = api_main.app

    try:
        listen_sock = bind_socket(UI_HOST, UI_PORT)
    except OSError as exc:
        err.write(
            redact_diagnostics(
                f"UI startup error: unable to bind {UI_HOST}:{UI_PORT} ({exc}). "
                "Stop the process using that port and try again.\n",
                secrets,
            )
        )
        err.flush()
        return 3

    cancel_event = threading.Event()
    launch_thread: threading.Thread | None = None
    launch_lock = threading.Lock()
    launched = False

    def _on_ready() -> None:
        nonlocal launch_thread, launched
        with launch_lock:
            if launched:
                return
            launched = True
        out.write(f"Mora Workbench running at {UI_URL}\nPress Ctrl+C to stop.\n")
        out.flush()
        if open_app and not cancel_event.is_set():
            launch_thread = threading.Thread(
                target=launch_fn,
                kwargs={"url": UI_URL, "cancel_event": cancel_event, "stream": out},
                name="mora-ui-browser-launch",
                daemon=True,
            )
            launch_thread.start()

    uvicorn_config = _build_uvicorn_config(app)
    factory = _WorkbenchServer if server_factory is None else server_factory
    server = factory(uvicorn_config, on_ready=_on_ready)

    try:
        asyncio.run(
            server.serve(sockets=[listen_sock]),
            loop_factory=uvicorn_config.get_loop_factory(),
        )
        return 0
    except KeyboardInterrupt:
        return 0
    except SystemExit as exc:
        if exc.code is None:
            return 0
        return exc.code if isinstance(exc.code, int) else 3
    except BaseException as exc:
        err.write(redact_diagnostics(f"UI server error: {exc}\n", secrets))
        err.flush()
        return 3
    finally:
        cancel_event.set()
        try:
            listen_sock.close()
        except OSError:
            pass
        if launch_thread is not None and launch_thread.is_alive():
            launch_thread.join(timeout=LAUNCHER_THREAD_JOIN_TIMEOUT_S)
