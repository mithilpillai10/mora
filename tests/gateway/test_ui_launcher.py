"""Deterministic tests for the Mora Workbench UI launcher and CLI dispatch."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import copy
import json
import logging
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
from typing import Any
from unittest.mock import patch
import urllib.request

from fastapi import FastAPI
import pytest
import uvicorn.config

from tripwire.cli import main
from tripwire.ui_launcher import (
    BrowserCandidate,
    UI_HOST,
    UI_PORT,
    UI_URL,
    _StripQueryStringFilter,
    _WorkbenchServer,
    _bind_exclusive_loopback_socket,
    _build_uvicorn_config,
    _build_uvicorn_log_config,
    build_app_argv,
    discover_app_browsers,
    launch_browser_app,
    run_ui,
)


def _make_fake_exe(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"fake-browser")
    return path


def _make_dist(tmp_path: Path) -> Path:
    dist = tmp_path / "ui" / "dist"
    dist.mkdir(parents=True, exist_ok=True)
    (dist / "index.html").write_text("<!doctype html><title>Mora</title>", encoding="utf-8")
    return dist


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_root_help_lists_ui_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "ui" in out


def test_ui_help_describes_app_flag_and_loopback_url(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["ui", "--help"]) == 0
    out = capsys.readouterr().out
    assert "--app" in out
    assert UI_URL in out


@pytest.mark.parametrize("argv", [["ui", "--bogus"], ["ui", "--host", "0.0.0.0"], ["ui", "--port", "9000"]])
def test_ui_rejects_unknown_or_override_flags(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Usage error" in captured.err


def test_ui_cli_dispatches_open_app_false_and_true(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[bool] = []
    monkeypatch.setattr("tripwire.ui_launcher.run_ui", lambda *, open_app=False: (calls.append(open_app), 0)[1])
    assert main(["ui"]) == 0
    assert main(["ui", "--app"]) == 0
    assert calls == [False, True]


def test_python_module_tripwire_ui_help() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "tripwire", "ui", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "--app" in proc.stdout
    assert UI_URL in proc.stdout


def test_uvicorn_config_locked_to_single_loopback_worker() -> None:
    cfg = _build_uvicorn_config(FastAPI())
    assert cfg.host == UI_HOST == "127.0.0.1"
    assert cfg.port == UI_PORT == 8000
    assert cfg.workers == 1
    assert cfg.reload is False


def test_missing_ui_dist_fails_nonzero_without_binding_or_launching(tmp_path: Path) -> None:
    missing_dist = tmp_path / "missing" / "dist"
    bound = False
    launched = False
    stdout = io.StringIO()
    stderr = io.StringIO()

    def _bind(host: str, port: int) -> socket.socket:
        nonlocal bound
        bound = True
        raise AssertionError("bind must not be called when UI build is missing")

    def _launch(**kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("launch must not be called when UI build is missing")

    code = run_ui(
        open_app=True,
        resolve_dist_dir=lambda: missing_dist,
        bind_socket=_bind,
        launch_fn=_launch,
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 2
    assert bound is False
    assert launched is False
    assert "npm --prefix frontend ci && npm --prefix frontend run build" in stderr.getvalue()


def test_browser_discovery_priority_spaces_and_platform(tmp_path: Path) -> None:
    pf_x86 = tmp_path / "Program Files (x86)"
    pf = tmp_path / "Program Files"
    local = tmp_path / "Local App Data"
    edge_x86 = _make_fake_exe(pf_x86 / "Microsoft" / "Edge" / "Application" / "msedge.exe")
    edge_pf = _make_fake_exe(pf / "Microsoft" / "Edge" / "Application" / "msedge.exe")
    chrome_pf = _make_fake_exe(pf / "Google" / "Chrome" / "Application" / "chrome.exe")
    chrome_local = _make_fake_exe(local / "Google" / "Chrome" / "Application" / "chrome.exe")

    env = {
        "PROGRAMFILES(X86)": str(pf_x86),
        "PROGRAMFILES": str(pf),
        "LOCALAPPDATA": str(local),
    }
    found = discover_app_browsers(platform="win32", env=env)
    assert [(c.kind, c.path) for c in found] == [
        ("edge", edge_x86),
        ("edge", edge_pf),
        ("chrome", chrome_pf),
        ("chrome", chrome_local),
    ]

    # Duplicate base directories should not produce duplicate candidates.
    dup_env = {"PROGRAMFILES(X86)": str(pf_x86), "PROGRAMFILES": str(pf_x86)}
    dup_found = discover_app_browsers(platform="win32", env=dup_env)
    assert [c.path for c in dup_found] == [edge_x86]

    # Relative or traversal paths are rejected.
    bad_env = {
        "PROGRAMFILES": "relative/path",
        "PROGRAMFILES(X86)": str(pf_x86 / ".." / "Program Files (x86)"),
    }
    assert discover_app_browsers(platform="win32", env=bad_env) == []

    # Unsupported platforms skip Windows executable discovery.
    assert discover_app_browsers(platform="linux", env=env) == []
    assert discover_app_browsers(platform="darwin", env=env) == []


def test_build_app_argv_exact_and_no_unsafe_flags(tmp_path: Path) -> None:
    exe = tmp_path / "Program Files" / "Google" / "Chrome" / "Application" / "chrome.exe"
    argv = build_app_argv(exe, UI_URL)
    assert argv == [str(exe), f"--app={UI_URL}"]
    with pytest.raises(ValueError):
        build_app_argv(Path("chrome.exe"), UI_URL)


def test_launch_browser_priority_exact_argv_and_no_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRIPWIRE_API_TOKEN", "super-secret-token-value")
    edge = BrowserCandidate("edge", _make_fake_exe(tmp_path / "Program Files (x86)" / "Edge" / "msedge.exe"))
    chrome = BrowserCandidate("chrome", _make_fake_exe(tmp_path / "Program Files" / "Chrome" / "chrome.exe"))

    popen_calls: list[tuple[list[str], dict[str, Any]]] = []
    fallback_calls: list[str] = []

    def _popen(argv: list[str], **kwargs: Any) -> object:
        popen_calls.append((argv, kwargs))
        return object()

    result = launch_browser_app(
        UI_URL,
        candidates=[edge, chrome],
        popen=_popen,
        open_fallback=lambda url: (fallback_calls.append(url), True)[1],
        stream=io.StringIO(),
    )
    assert result.ok is True and result.method == "edge" and result.target == str(edge.path)
    assert len(popen_calls) == 1
    argv, kwargs = popen_calls[0]
    assert argv == [str(edge.path), f"--app={UI_URL}"]
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL
    assert kwargs["stdout"] is subprocess.DEVNULL
    assert kwargs["stderr"] is subprocess.DEVNULL
    assert "super-secret-token-value" not in " ".join(argv)
    assert fallback_calls == []


def test_launch_falls_back_from_edge_to_chrome_then_webbrowser(tmp_path: Path) -> None:
    edge = BrowserCandidate("edge", _make_fake_exe(tmp_path / "Edge Path" / "msedge.exe"))
    chrome = BrowserCandidate("chrome", _make_fake_exe(tmp_path / "Chrome Path" / "chrome.exe"))
    attempts: list[list[str]] = []

    def _edge_fails(argv: list[str], **kwargs: Any) -> object:
        attempts.append(argv)
        if argv[0] == str(edge.path):
            raise OSError("edge failed")
        return object()

    fallback_calls: list[str] = []
    result = launch_browser_app(
        UI_URL,
        candidates=[edge, chrome],
        popen=_edge_fails,
        open_fallback=lambda url: (fallback_calls.append(url), True)[1],
        stream=io.StringIO(),
    )
    assert result.ok is True and result.method == "chrome"
    assert attempts == [[str(edge.path), f"--app={UI_URL}"], [str(chrome.path), f"--app={UI_URL}"]]
    assert fallback_calls == []

    # Both fail -> webbrowser.open
    def _all_fail(argv: list[str], **kwargs: Any) -> object:
        raise OSError("spawn failed")

    result_fb = launch_browser_app(
        UI_URL,
        candidates=[edge, chrome],
        popen=_all_fail,
        open_fallback=lambda url: (fallback_calls.append(url), True)[1],
        stream=io.StringIO(),
    )
    assert result_fb.ok is True and result_fb.method == "webbrowser"
    assert fallback_calls == [UI_URL]


@pytest.mark.parametrize("fallback_mode", ["false", "raise"])
def test_launch_fallback_failure_prints_manual_url_without_secrets(
    fallback_mode: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("TRIPWIRE_API_TOKEN", "top-secret-launcher-token")
    stream = io.StringIO()

    def _fallback(url: str) -> bool:
        if fallback_mode == "raise":
            raise RuntimeError("no browser handler")
        return False

    result = launch_browser_app(
        UI_URL,
        candidates=[],
        open_fallback=_fallback,
        stream=stream,
    )
    assert result.ok is False and result.method == "manual" and result.target is None
    text = stream.getvalue()
    assert UI_URL in text
    assert "top-secret-launcher-token" not in text


def test_launch_respects_cancel_event_before_and_between_candidates(tmp_path: Path) -> None:
    edge = BrowserCandidate("edge", _make_fake_exe(tmp_path / "msedge.exe"))
    chrome = BrowserCandidate("chrome", _make_fake_exe(tmp_path / "chrome.exe"))

    pre_cancelled = threading.Event()
    pre_cancelled.set()
    called = False

    def _unexpected(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("must not spawn when cancelled")

    res = launch_browser_app(
        UI_URL,
        candidates=[edge, chrome],
        popen=_unexpected,
        open_fallback=_unexpected,
        cancel_event=pre_cancelled,
        stream=io.StringIO(),
    )
    assert res.method == "cancelled" and res.ok is False and called is False

    mid_cancel = threading.Event()
    seen: list[str] = []

    def _fail_and_cancel(argv: list[str], **kwargs: Any) -> Any:
        seen.append(argv[0])
        mid_cancel.set()
        raise OSError("boom")

    res2 = launch_browser_app(
        UI_URL,
        candidates=[edge, chrome],
        popen=_fail_and_cancel,
        open_fallback=_unexpected,
        cancel_event=mid_cancel,
        stream=io.StringIO(),
    )
    assert res2.method == "cancelled" and res2.ok is False
    assert seen == [str(edge.path)]


def test_occupied_port_with_responsive_listener_never_launches_or_runs_lifespan(tmp_path: Path) -> None:
    class _OkHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"already-listening")

        def log_message(self, format: str, *args: Any) -> None:
            pass

    existing = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    port = existing.server_address[1]
    thread = threading.Thread(target=existing.serve_forever, daemon=True)
    thread.start()
    try:
        # Confirm the pre-existing listener is actively responding HTTP 200.
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
            assert resp.status == 200 and resp.read() == b"already-listening"

        lifespan_entered = False
        launched = False

        @asynccontextmanager
        async def _lifespan(_app: FastAPI):
            nonlocal lifespan_entered
            lifespan_entered = True
            yield

        def _unexpected_launch(**kwargs: Any) -> Any:
            nonlocal launched
            launched = True
            raise AssertionError("must not launch when port is occupied")

        stderr = io.StringIO()
        code = run_ui(
            open_app=True,
            resolve_dist_dir=lambda: _make_dist(tmp_path),
            bind_socket=lambda _h, _p: _bind_exclusive_loopback_socket("127.0.0.1", port),
            app=FastAPI(lifespan=_lifespan),
            launch_fn=_unexpected_launch,
            stdout=io.StringIO(),
            stderr=stderr,
        )
        assert code == 3
        assert lifespan_entered is False
        assert launched is False
        assert "unable to bind" in stderr.getvalue()
    finally:
        existing.shutdown()
        existing.server_close()
        thread.join(timeout=2)


def test_lifespan_startup_failure_never_launches_and_releases_port(tmp_path: Path) -> None:
    port = _free_loopback_port()
    launched = False

    @asynccontextmanager
    async def _failing_lifespan(_app: FastAPI):
        raise RuntimeError("simulated worker lock failure")
        yield  # pragma: no cover

    def _launch(**kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("must not launch on lifespan failure")

    code = run_ui(
        open_app=True,
        resolve_dist_dir=lambda: _make_dist(tmp_path),
        bind_socket=lambda _h, _p: _bind_exclusive_loopback_socket("127.0.0.1", port),
        app=FastAPI(lifespan=_failing_lifespan),
        launch_fn=_launch,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert code == 3
    assert launched is False

    # Port must be immediately rebindable after failed startup.
    rebound = _bind_exclusive_loopback_socket("127.0.0.1", port)
    rebound.close()


def test_readiness_ordering_launch_once_and_nonblocking(tmp_path: Path) -> None:
    port = _free_loopback_port()
    events: list[str] = []
    launch_entered = threading.Event()
    release_launch = threading.Event()
    holder: dict[str, _WorkbenchServer] = {}

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        events.append("lifespan_enter")
        yield
        events.append("lifespan_exit")

    test_app = FastAPI(lifespan=_lifespan)

    @test_app.get("/health")
    async def _health() -> dict[str, str]:
        return {"status": "ok"}

    def _server_factory(cfg: Any, *, on_ready: Any) -> _WorkbenchServer:
        srv = _WorkbenchServer(cfg, on_ready=on_ready)
        holder["server"] = srv
        return srv

    def _blocking_launch(**kwargs: Any) -> Any:
        events.append("launch_called")
        assert holder["server"].started is True
        launch_entered.set()
        release_launch.wait(timeout=5)
        return None

    result_box: list[int] = []
    server_thread = threading.Thread(
        target=lambda: result_box.append(
            run_ui(
                open_app=True,
                resolve_dist_dir=lambda: _make_dist(tmp_path),
                bind_socket=lambda _h, _p: _bind_exclusive_loopback_socket("127.0.0.1", port),
                app=test_app,
                launch_fn=_blocking_launch,
                server_factory=_server_factory,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )
        ),
        daemon=True,
    )
    server_thread.start()
    try:
        assert launch_entered.wait(timeout=5)
        # Server must remain responsive even while browser launch is still blocked.
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as resp:
            assert resp.status == 200
        # Calling _fire_ready_once again must be a no-op.
        holder["server"]._fire_ready_once()
        release_launch.set()
        holder["server"].should_exit = True
        server_thread.join(timeout=5)
    finally:
        release_launch.set()
        if "server" in holder:
            holder["server"].should_exit = True
        server_thread.join(timeout=5)

    assert result_box == [0]
    assert events == ["lifespan_enter", "launch_called", "lifespan_exit"]

    # Port must be immediately rebindable after clean shutdown.
    rebound = _bind_exclusive_loopback_socket("127.0.0.1", port)
    rebound.close()


def test_server_only_mode_does_not_launch_browser(tmp_path: Path) -> None:
    port = _free_loopback_port()
    launched = False
    holder: dict[str, _WorkbenchServer] = {}
    ready = threading.Event()
    stdout = io.StringIO()

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        yield

    test_app = FastAPI(lifespan=_lifespan)

    def _server_factory(cfg: Any, *, on_ready: Any) -> _WorkbenchServer:
        def _wrapped_ready() -> None:
            on_ready()
            ready.set()

        srv = _WorkbenchServer(cfg, on_ready=_wrapped_ready)
        holder["server"] = srv
        return srv

    def _launch(**kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("server-only mode must not launch browser")

    result_box: list[int] = []
    thread = threading.Thread(
        target=lambda: result_box.append(
            run_ui(
                open_app=False,
                resolve_dist_dir=lambda: _make_dist(tmp_path),
                bind_socket=lambda _h, _p: _bind_exclusive_loopback_socket("127.0.0.1", port),
                app=test_app,
                launch_fn=_launch,
                server_factory=_server_factory,
                stdout=stdout,
                stderr=io.StringIO(),
            )
        ),
        daemon=True,
    )
    thread.start()
    assert ready.wait(timeout=5)
    holder["server"].should_exit = True
    thread.join(timeout=5)

    assert result_box == [0]
    assert launched is False
    assert UI_URL in stdout.getvalue()


def test_startup_cancellation_and_should_exit_never_launch_and_cleanup(tmp_path: Path) -> None:
    port = _free_loopback_port()
    launched = False

    def _launch(**kwargs: Any) -> Any:
        nonlocal launched
        launched = True
        raise AssertionError("must not launch on cancellation")

    class _CancellingServer:
        def __init__(self, cfg: Any, *, on_ready: Any) -> None:
            self.on_ready = on_ready

        async def serve(self, sockets: list[socket.socket] | None = None) -> None:
            raise asyncio.CancelledError("startup cancelled")

    code = run_ui(
        open_app=True,
        resolve_dist_dir=lambda: _make_dist(tmp_path),
        bind_socket=lambda _h, _p: _bind_exclusive_loopback_socket("127.0.0.1", port),
        app=FastAPI(),
        launch_fn=_launch,
        server_factory=_CancellingServer,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert code == 3
    assert launched is False
    rebound = _bind_exclusive_loopback_socket("127.0.0.1", port)
    rebound.close()

    # _WorkbenchServer must not fire on_ready when should_exit is already set.
    fired = False

    async def _exercise_should_exit() -> None:
        cfg = _build_uvicorn_config(FastAPI())
        srv = _WorkbenchServer(cfg, on_ready=lambda: _mark_fired())
        srv.should_exit = True

        async def _fake_super_startup(self_arg: Any, sockets: Any = None) -> None:
            self_arg.started = True

        with patch("uvicorn.Server.startup", new=_fake_super_startup):
            await srv.startup(sockets=None)

    def _mark_fired() -> None:
        nonlocal fired
        fired = True

    asyncio.run(_exercise_should_exit())
    assert fired is False


def test_keyboard_interrupt_returns_zero_and_releases_port(tmp_path: Path) -> None:
    port = _free_loopback_port()
    events: list[str] = []

    class _InterruptServer:
        def __init__(self, cfg: Any, *, on_ready: Any) -> None:
            self.on_ready = on_ready

        async def serve(self, sockets: list[socket.socket] | None = None) -> None:
            self.on_ready()
            events.append("serving")
            raise KeyboardInterrupt()

    def _launch(*, url: str, cancel_event: threading.Event, stream: Any) -> None:
        assert cancel_event.wait(timeout=2)
        events.append("cancel_observed")

    code = run_ui(
        open_app=True,
        resolve_dist_dir=lambda: _make_dist(tmp_path),
        bind_socket=lambda _h, _p: _bind_exclusive_loopback_socket("127.0.0.1", port),
        app=FastAPI(),
        launch_fn=_launch,
        server_factory=_InterruptServer,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert code == 0
    assert events == ["serving", "cancel_observed"]
    rebound = _bind_exclusive_loopback_socket("127.0.0.1", port)
    rebound.close()


def test_uvicorn_log_config_does_not_mutate_shared_defaults() -> None:
    snapshot = copy.deepcopy(uvicorn.config.LOGGING_CONFIG)
    custom = _build_uvicorn_log_config()
    assert uvicorn.config.LOGGING_CONFIG == snapshot
    assert custom["filters"]["strip_query"]["()"] is _StripQueryStringFilter
    assert "strip_query" in custom["loggers"]["uvicorn.error"]["filters"]
    assert "strip_query" in custom["loggers"]["uvicorn.access"]["filters"]
    cfg = _build_uvicorn_config(FastAPI())
    assert isinstance(cfg.log_config, dict)
    assert "strip_query" in cfg.log_config["loggers"]["uvicorn.error"]["filters"]
    assert "strip_query" in cfg.log_config["loggers"]["uvicorn.access"]["filters"]


def test_strip_query_filter_handles_http_ws_and_formatted_args() -> None:
    flt = _StripQueryStringFilter()

    # HTTP access 5-tuple preserves tuple shape and status code
    http_rec = logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        __file__,
        1,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "POST", "/ws/ticket?ticket=SECRET1&token=SECRET2#frag", "1.1", 200),
        None,
    )
    assert flt.filter(http_rec) is True
    assert len(http_rec.args) == 5
    assert http_rec.args[2] == "/ws/ticket"
    assert http_rec.getMessage() == '127.0.0.1:5000 - "POST /ws/ticket HTTP/1.1" 200'

    # WebSocket accepted / 403 / generic status tuples
    for msg, args, expected in (
        (
            '%s - "WebSocket %s" [accepted]',
            ("127.0.0.1:5001", "/ws?ticket=WSSECRET1"),
            '127.0.0.1:5001 - "WebSocket /ws" [accepted]',
        ),
        (
            '%s - "WebSocket %s" 403',
            ("127.0.0.1:5002", "/ws?ticket=WSSECRET2&a=%20b"),
            '127.0.0.1:5002 - "WebSocket /ws" 403',
        ),
        (
            '%s - "WebSocket %s" %d',
            ("127.0.0.1:5003", "/ws?token=WSSECRET3#hash", 401),
            '127.0.0.1:5003 - "WebSocket /ws" 401',
        ),
    ):
        rec = logging.LogRecord("uvicorn.error", logging.INFO, __file__, 1, msg, args, None)
        assert flt.filter(rec) is True
        assert rec.getMessage() == expected

    # Pre-formatted string message without args
    raw_rec = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        __file__,
        1,
        'Rejected "WebSocket /ws?ticket=RAWSECRET" 403',
        (),
        None,
    )
    assert flt.filter(raw_rec) is True
    assert raw_rec.getMessage() == 'Rejected "WebSocket /ws" 403'

    # Unknown template with dict args including percent-encoding in query
    dict_rec = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        __file__,
        1,
        'Request %(method)s %(target)s failed',
        {"method": "GET", "target": "/health?token=DICTSECRET%20X"},
        None,
    )
    assert flt.filter(dict_rec) is True
    assert "DICTSECRET" not in dict_rec.getMessage()
    assert "Request GET /health failed" == dict_rec.getMessage()

    # Non-request lifecycle/error diagnostics preserved intact
    info_rec = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        __file__,
        1,
        "Application startup complete.",
        (),
        None,
    )
    assert flt.filter(info_rec) is True
    assert info_rec.getMessage() == "Application startup complete."


def test_real_uvicorn_logs_redact_ws_tickets_and_http_queries(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    events_path.write_text("", encoding="utf-8")
    token = "SYNTH-REGRESSION-TOKEN-987654321"
    probe = "SYNTHQUERYPROBE99"
    env = os.environ.copy()
    env["API_EVENTS_PATH"] = str(events_path)
    env["TRIPWIRE_API_TOKEN"] = token

    script = f"""
import asyncio, json, os, socket, threading, urllib.error, urllib.request
import api.main as api_main
from tripwire.ui_launcher import _WorkbenchServer, _build_uvicorn_config
from websockets.exceptions import InvalidStatus
from websockets.sync.client import connect

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
port = sock.getsockname()[1]
sock.listen(128)
sock.setblocking(False)

cfg = _build_uvicorn_config(api_main.app)
cfg.port = port
ready = threading.Event()
srv = _WorkbenchServer(cfg, on_ready=ready.set)
t = threading.Thread(target=lambda: asyncio.run(srv.serve(sockets=[sock])), daemon=True)
t.start()
assert ready.wait(10)

tok = os.environ["TRIPWIRE_API_TOKEN"]
try:
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{{port}}/policy", timeout=3)
        raise AssertionError("expected 401")
    except urllib.error.HTTPError as exc:
        assert exc.code == 401

    req = urllib.request.Request(
        f"http://127.0.0.1:{{port}}/ws/ticket?probe={probe}",
        method="POST",
        headers={{"Authorization": f"Bearer {{tok}}"}},
    )
    with urllib.request.urlopen(req, timeout=3) as resp:
        assert resp.status == 200
        ticket = json.loads(resp.read().decode())["ticket"]

    with urllib.request.urlopen(f"http://127.0.0.1:{{port}}/health?ticket={{ticket}}&token={{tok}}", timeout=3) as resp:
        assert resp.status == 200

    with connect(f"ws://127.0.0.1:{{port}}/ws?ticket={{ticket}}"):
        pass

    for bad_query in (f"ticket={{ticket}}", f"token={{tok}}"):
        try:
            with connect(f"ws://127.0.0.1:{{port}}/ws?{{bad_query}}"):
                raise AssertionError("expected WS rejection")
        except InvalidStatus as exc:
            assert exc.response.status_code == 403
finally:
    srv.should_exit = True
    t.join(10)
    sock.close()
print("TICKET_CHECK_OK:" + str(ticket not in ""))
"""
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(Path(__file__).resolve().parents[2]),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    combined = proc.stdout + "\n" + proc.stderr

    # Sensitive values and query strings must never appear in stdout or stderr.
    assert token not in combined
    assert probe not in combined
    assert "?ticket=" not in combined
    assert "?token=" not in combined
    assert "&token=" not in combined
    assert "?probe=" not in combined
    assert re.search(r'"(?:GET|POST|WebSocket)\s+[^"]*\?', combined) is None
    assert re.search(r"[A-Za-z0-9_-]{43}", combined) is None

    # Useful diagnostics must remain intact.
    assert '"GET /policy HTTP/1.1" 401' in proc.stdout
    assert '"POST /ws/ticket HTTP/1.1" 200' in proc.stdout
    assert '"GET /health HTTP/1.1" 200' in proc.stdout
    assert "Application startup complete." in proc.stderr
    assert '"WebSocket /ws" [accepted]' in proc.stderr
    assert '"WebSocket /ws" 403' in proc.stderr
    assert "connection rejected (403 Forbidden)" in proc.stderr
    assert "Application shutdown complete." in proc.stderr
