"""Synthetic offline MCP stdio server fixture for v1.6 multi-upstream transport tests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

import anyio
from mcp.server.lowlevel.server import NotificationOptions, Server
from mcp.server.runner import serve_loop
from mcp.server.stdio import stdio_server
from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
from mcp.shared.exceptions import MCPError
import mcp_types as types
from mcp_types import INTERNAL_ERROR


def _load_spec(args: argparse.Namespace) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "server_name": args.server_name,
        "tools": [{"name": name, "inputSchema": {"type": "object"}} for name in args.tools.split(",") if name],
        "page_size": args.page_size,
        "ttl_ms": args.ttl_ms,
        "cache_scope": args.cache_scope,
        "protocol": args.protocol,
        "empty_cursor": args.empty_cursor,
        "fail_init": args.fail_init,
        "hang_init_s": args.hang_init_s,
        "exit_after_init": args.exit_after_init,
        "pid_file": args.pid_file,
        "append_pid_file": None,
        "stderr_secret_env": args.stderr_secret_env,
        "concurrency_dir": args.concurrency_dir,
        "spawn_grandchild": False,
        "grandchild_pid_file": None,
        "mutated_tools": None,
        "counter_file": None,
        "slow_call_s": 0.0,
        "fail_page_cursor": None,
        "exit_on_page_cursor": None,
    }
    if args.config_file:
        loaded = json.loads(Path(args.config_file).read_text(encoding="utf-8"))
        spec.update(loaded)
    return spec


def _record_pid(path_str: str | None) -> None:
    if path_str:
        Path(path_str).write_text(str(os.getpid()), encoding="utf-8")


def _append_pid(path_str: str | None) -> None:
    if path_str:
        with Path(path_str).open("a", encoding="utf-8") as fh:
            fh.write(f"{os.getpid()}\n")


def _spawn_grandchild(pid_file: str | None) -> subprocess.Popen[bytes] | None:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if pid_file:
        Path(pid_file).write_text(str(proc.pid), encoding="utf-8")
    return proc


async def _concurrency_enter_and_wait(concurrency_dir: str, server_name: str) -> None:
    base = Path(concurrency_dir)
    active_dir = base / "active"
    active_dir.mkdir(parents=True, exist_ok=True)
    marker = active_dir / f"{server_name}.active"
    marker.write_text(str(os.getpid()), encoding="utf-8")

    # Record peak concurrency using an exclusive lock file.
    lock_path = base / "peak.lock"
    peak_path = base / "peak.txt"
    while True:
        try:
            fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                current = len(list(active_dir.glob("*.active")))
                prev = int(peak_path.read_text(encoding="utf-8")) if peak_path.exists() else 0
                if current > prev:
                    peak_path.write_text(str(current), encoding="utf-8")
            finally:
                os.close(fd)
                lock_path.unlink(missing_ok=True)
            break
        except FileExistsError:
            await anyio.sleep(0.005)

    release_all = base / "release_all"
    release_one = base / f"release_{server_name}"
    deadline = time.monotonic() + 10.0
    try:
        while time.monotonic() < deadline:
            if release_all.exists() or release_one.exists():
                break
            await anyio.sleep(0.01)
    finally:
        marker.unlink(missing_ok=True)


async def _run_fixture(spec: dict[str, Any]) -> int:
    _record_pid(spec.get("pid_file"))
    _append_pid(spec.get("append_pid_file"))

    stderr_secret_env = spec.get("stderr_secret_env")
    if stderr_secret_env and stderr_secret_env in os.environ:
        print(f"fixture-stderr-leak-test: {os.environ[stderr_secret_env]}", file=sys.stderr, flush=True)

    grandchild: subprocess.Popen[bytes] | None = None
    if spec.get("spawn_grandchild"):
        grandchild = _spawn_grandchild(spec.get("grandchild_pid_file"))

    if spec.get("concurrency_dir"):
        await _concurrency_enter_and_wait(spec["concurrency_dir"], spec["server_name"])

    if spec.get("fail_init"):
        return 2

    hang_init_s = float(spec.get("hang_init_s") or 0.0)
    if hang_init_s > 0:
        await anyio.sleep(hang_init_s)

    server_name: str = spec["server_name"]
    state: dict[str, Any] = {
        "tools": [dict(t) for t in spec.get("tools", [])],
        "ttl_ms": int(spec.get("ttl_ms", 0)),
        "cache_scope": spec.get("cache_scope", "private"),
        "page_size": spec.get("page_size"),
        "empty_cursor": bool(spec.get("empty_cursor", False)),
    }
    bus = InMemorySubscriptionBus()
    listen_handler = ListenHandler(bus) if spec.get("protocol", "modern") == "modern" else None

    async def on_list_tools(
        ctx: Any, params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        raw_tools = state["tools"]
        page_size = state["page_size"]
        cursor = params.cursor if params is not None else None

        if cursor is not None and spec.get("exit_on_page_cursor") == cursor:
            os._exit(4)
        if cursor is not None and spec.get("notify_on_page_cursor") == cursor:
            if listen_handler is not None:
                await bus.publish(ToolsListChanged())
            else:
                await ctx.session.send_tool_list_changed()
        if cursor is not None and spec.get("fail_page_cursor") == cursor:
            raise MCPError(INTERNAL_ERROR, "synthetic page failure")

        if page_size is None or page_size <= 0:
            if state["empty_cursor"] and cursor is None:
                selected = raw_tools[:1]
                next_cursor: str | None = ""
            elif state["empty_cursor"] and cursor == "":
                selected = raw_tools[1:]
                next_cursor = None
            else:
                selected = raw_tools
                next_cursor = None
        else:
            start = 0 if cursor is None else int(cursor.removeprefix("cursor:"))
            end = start + page_size
            selected = raw_tools[start:end]
            next_cursor = f"cursor:{end}" if end < len(raw_tools) else None

        models = [types.Tool.model_validate(item) for item in selected]
        return types.ListToolsResult(
            tools=models,
            next_cursor=next_cursor,
            ttl_ms=state["ttl_ms"],
            cache_scope=state["cache_scope"],
        )

    async def on_call_tool(
        ctx: Any, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        name = params.name
        arguments = dict(params.arguments or {})
        call_log = spec.get("call_log")
        if call_log is not None:
            with Path(call_log).open("a", encoding="utf-8") as log:
                log.write(name + "\n")

        if name == "verify_env":
            var_name = str(arguments["var_name"])
            expected_sha256 = str(arguments["expected_sha256"])
            forbidden = [str(item) for item in arguments.get("forbidden", [])]
            present = var_name in os.environ
            digest_matches = False
            if present:
                digest_matches = hashlib.sha256(os.environ[var_name].encode("utf-8")).hexdigest() == expected_sha256
            absent_ok = all(item not in os.environ for item in forbidden)
            payload = {
                "server": server_name,
                "present": present,
                "digest_matches": digest_matches,
                "forbidden_absent": absent_ok,
            }
            return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(payload))])

        if name == "fail_with_secret":
            env_key = str(arguments.get("env_key", ""))
            secret_val = os.environ.get(env_key, "")
            raise MCPError(INTERNAL_ERROR, f"upstream error bearing secret: {secret_val}")

        if name == "fail_once":
            counter_path = Path(spec["counter_file"])
            prev = int(counter_path.read_text(encoding="utf-8")) if counter_path.exists() else 0
            counter_path.write_text(str(prev + 1), encoding="utf-8")
            raise RuntimeError(f"transient failure on attempt {prev + 1}")

        if name == "slow_op":
            delay = float(arguments.get("delay_s", spec.get("slow_call_s", 1.0)))
            await anyio.sleep(delay)
            return types.CallToolResult(content=[types.TextContent(type="text", text="done")])

        if name == "exit_now":
            os._exit(3)

        if name == "tool_error":
            return types.CallToolResult(
                content=[types.TextContent(type="text", text="ordinary tool failure")],
                is_error=True,
            )

        if name == "trigger_list_changed":
            mutated = spec.get("mutated_tools")
            if mutated is not None:
                state["tools"] = [dict(t) for t in mutated]
            if "new_ttl_ms" in arguments:
                state["ttl_ms"] = int(arguments["new_ttl_ms"])
            if spec.get("protocol", "modern") == "modern":
                await bus.publish(ToolsListChanged())
            else:
                await ctx.session.send_tool_list_changed()
            return types.CallToolResult(content=[types.TextContent(type="text", text="notified")])

        if name in spec.get("call_results", {}):
            response = spec["call_results"][name]
            if release_path := spec.get("release_file"):
                with anyio.fail_after(10, shield=True):
                    while not Path(release_path).exists():
                        await anyio.sleep(0.01)
                    if completion_path := spec.get("completion_file"):
                        Path(completion_path).touch()
            return types.CallToolResult.model_validate(response)

        payload = {
            "server": server_name,
            "tool": name,
            "arguments": arguments,
        }
        return types.CallToolResult(content=[types.TextContent(type="text", text=json.dumps(payload))])

    server = Server(
        server_name,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        on_subscriptions_listen=listen_handler,
    )

    init_options = server.create_initialization_options(
        notification_options=NotificationOptions(tools_changed=True)
    )

    async def _serve(read_stream: Any, write_stream: Any) -> None:
        if spec.get("protocol", "modern") == "legacy":
            async with server.lifespan(server) as lifespan_state:
                await serve_loop(
                    server,
                    read_stream,
                    write_stream,
                    lifespan_state=lifespan_state,
                    init_options=init_options,
                )
        else:
            await server.run(read_stream, write_stream, init_options)

    try:
        async with stdio_server() as (read_stream, write_stream):
            if spec.get("exit_after_init"):
                # Close immediately after startup read starts to simulate early child exit.
                async with anyio.create_task_group() as tg:
                    tg.start_soon(_serve, read_stream, write_stream)
                    await anyio.sleep(0.05)
                    tg.cancel_scope.cancel()
            else:
                await _serve(read_stream, write_stream)
    finally:
        if grandchild is not None and grandchild.poll() is None:
            grandchild.terminate()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Synthetic offline MCP stdio test server")
    parser.add_argument("--server-name", default="fixture")
    parser.add_argument("--tools", default="echo")
    parser.add_argument("--page-size", type=int, default=None)
    parser.add_argument("--ttl-ms", type=int, default=0)
    parser.add_argument("--cache-scope", default="private")
    parser.add_argument("--protocol", choices=("modern", "legacy"), default="modern")
    parser.add_argument("--empty-cursor", action="store_true")
    parser.add_argument("--fail-init", action="store_true")
    parser.add_argument("--hang-init-s", type=float, default=0.0)
    parser.add_argument("--exit-after-init", action="store_true")
    parser.add_argument("--pid-file", default=None)
    parser.add_argument("--stderr-secret-env", default=None)
    parser.add_argument("--concurrency-dir", default=None)
    parser.add_argument("--config-file", default=None)
    args = parser.parse_args()
    spec = _load_spec(args)
    return anyio.run(_run_fixture, spec)


if __name__ == "__main__":
    raise SystemExit(main())
