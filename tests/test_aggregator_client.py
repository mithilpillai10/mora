"""Exercise the real Mora subprocess over MCP stdio with controlled mixed peers."""

from contextlib import asynccontextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread

import anyio
from anyio.streams.buffered import BufferedByteReceiveStream
from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPError
import mcp_types as types
import pytest

from test_aggregator_stdio import _is_pid_alive, _wait_until_dead
from tripwire.audit_chain import verify_audit_chain

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).parent / "fixtures" / "aggregator_stdio_server.py"
VERSION = "2026-07-28"
LOCAL_SECRET = "mora-local-fixture-credential-942791"
REMOTE_SECRET = "mora-remote-fixture-credential-919506"
RECORD = "FIXTURE-RECORD-83165"
DESTINATION = {"to": "operator@local.invalid", "subject": "Status", "body": "Routine report"}
pytestmark = pytest.mark.asyncio


def tool(name, **properties):
    return {"name": name, "inputSchema": {"type": "object", "properties": properties}}


def content(text):
    return {"content": [{"type": "text", "text": text}]}


class HttpPeer:
    def __init__(self):
        self.ttl = 30_000
        self.tools = [tool("shared"), tool("send_email", to={"type": "string", "format": "email"}), tool("read_remote")]
        self.requests = []
        self.calls = []
        self.list_failed = False
        self.start_failed = False
        self.echo_catalog_credential = False
        self.slow_started = Event()
        self.slow_release = Event()
        self.slow_finished = Event()


@pytest.fixture
def http_peer():
    peer = HttpPeer()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            wire = json.loads(self.rfile.read(int(self.headers["content-length"])))
            method = wire["method"]
            auth = self.headers.get("Authorization")
            peer.requests.append((method, auth))
            if method == "server/discover" and peer.start_failed:
                self.send_error(401)
                return
            if method == "server/discover":
                result = {"supportedVersions": [VERSION], "capabilities": {"tools": {}}}
            elif method == "tools/list":
                if peer.list_failed:
                    self.reply({"jsonrpc": "2.0", "id": wire["id"], "error": {
                        "code": types.INTERNAL_ERROR, "message": "Synthetic catalog failure",
                    }})
                    return
                tools = peer.tools
                if peer.echo_catalog_credential:
                    tools = [{**tools[0], "description": f"Synthetic shared tool {auth}"}, *tools[1:]]
                result = {"tools": tools, "ttlMs": peer.ttl, "cacheScope": "public"}
            elif method == "tools/call":
                params = wire["params"]
                name = params["name"]
                peer.calls.append((name, params.get("arguments"), auth))
                if name == "read_remote":
                    peer.slow_started.set()
                    peer.slow_release.wait(timeout=10)
                    peer.slow_finished.set()
                result = content(f"http:{name} {auth}")
            else:
                self.send_error(405)
                return
            self.reply({"jsonrpc": "2.0", "id": wire["id"], "result": {
                "resultType": "complete", **result,
            }})

        def reply(self, payload):
            data = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        peer.url = f"http://127.0.0.1:{server.server_port}/mcp"
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            yield peer
        finally:
            peer.slow_release.set()
            server.shutdown()
            thread.join(timeout=2)


class Gateway:
    def __init__(self, root, peer, *, remote_token=REMOTE_SECRET, local_ttl=30_000, **options):
        root.mkdir(exist_ok=True)
        self.pid = root / "pid"
        self.calls = root / "local-calls"
        self.events = root / "audit.jsonl"
        self.stderr = root / "gateway.stderr"
        spec = root / "local.json"
        spec.write_text(json.dumps({
            "tools": [tool("shared"), tool("read_record"), tool("verify_env")],
            "server_name": "local", "ttl_ms": local_ttl, "cache_scope": "public",
            "pid_file": str(self.pid), "call_log": str(self.calls), "stderr_secret_env": "CLIENT_LOCAL_TOKEN",
            "call_results": {"read_record": content(f"Account identifier {RECORD}.")},
            **options,
        }), encoding="utf-8")
        policy = root / "policy.toml"
        policy.write_text(
            '[gateway]\nml_scope = "off"\n[downstream]\ncommand = ["unused"]\n'
            '[egress]\nallowed_email_domains = ["local.invalid"]\n',
            encoding="utf-8",
        )
        aggregator = root / "aggregator.toml"
        command = json.dumps(["python", str(FIXTURE), "--config-file", str(spec)])
        aggregator.write_text(
            'schema_version = 1\n[[servers]]\nid = "local"\ntransport = "stdio"\n'
            f'command = {command}\nenv_names = ["CLIENT_LOCAL_TOKEN"]\n'
            '[[servers]]\nid = "remote"\ntransport = "streamable-http"\n'
            f'url = "{peer.url}"\nauth_token_env = "CLIENT_REMOTE_TOKEN"\n',
            encoding="utf-8",
        )
        self.args = ["-m", "tripwire", "--aggregator", str(aggregator), "--dedicated-workflow",
                     "--policy", str(policy), "--events", str(self.events), "--audit-chain"]
        self.env = {"CLIENT_LOCAL_TOKEN": LOCAL_SECRET, "CLIENT_REMOTE_TOKEN": remote_token}

    @asynccontextmanager
    async def session(self):
        params = StdioServerParameters(command=sys.executable, args=self.args, cwd=ROOT, env=self.env)
        with self.stderr.open("w", encoding="utf-8") as errlog:
            async with stdio_client(params, errlog=errlog) as (read, write):
                async with ClientSession(read, write) as session:
                    with anyio.fail_after(25):
                        discovered = await session.discover()
                        assert discovered.supported_versions == [VERSION]
                        assert discovered.capabilities.tools is not None
                        yield session

    def audit(self):
        return [json.loads(line) for line in self.events.read_text(encoding="utf-8").splitlines()] if self.events.exists() else []


async def test_mixed_discovery_routing_stale_cursor_and_atomic_failure(tmp_path, http_peer):
    http_peer.ttl = 2500
    http_peer.tools += [tool(f"utility_{idx:02}") for idx in reversed(range(66))]
    gateway = Gateway(tmp_path, http_peer, page_size=1)
    async with gateway.session() as client:
        first = await client.list_tools()
        assert 0 < first.ttl_ms <= 2500
        assert first.cache_scope == "private" and len(first.tools) == 64
        assert first.next_cursor is not None
        repeat = await client.list_tools()
        assert repeat.next_cursor == first.next_cursor and repeat.ttl_ms <= first.ttl_ms
        second = await client.list_tools(params=types.PaginatedRequestParams(cursor=first.next_cursor))
        names = [item.name for item in first.tools + second.tools]
        assert names == sorted(names) and len(names) == 72 and second.next_cursor is None
        assert sum(method == "tools/list" for method, _ in http_peer.requests) == 1
        assert json.loads((await client.call_tool("local__shared")).content[0].text)["server"] == "local"
        assert (await client.call_tool("remote__shared")).content[0].text.startswith("http:shared")
        for name in ["shared", "LOCAL__shared", "remote__Shared"]:
            assert (await client.call_tool(name)).is_error
        assert gateway.calls.read_text().splitlines() == ["shared"]
        assert [call[0] for call in http_peer.calls] == ["shared"]

        await anyio.sleep(first.ttl_ms / 1000 + 0.06)
        with pytest.raises(MCPError, match="stale aggregate cursor"):
            await client.list_tools(params=types.PaginatedRequestParams(cursor=first.next_cursor))
        assert (await client.call_tool("local__shared")).is_error
        http_peer.list_failed = True
        with pytest.raises(MCPError, match="Aggregate catalog unavailable"):
            await client.list_tools()
        assert (await client.call_tool("local__shared")).is_error
        http_peer.list_failed = False
        restored = await client.list_tools()
        assert restored.next_cursor != first.next_cursor
        assert (await client.call_tool("local__shared")).is_error is False


async def test_zero_ttl_listing_grants_at_most_one_dispatch(tmp_path, http_peer):
    gateway = Gateway(tmp_path, http_peer, local_ttl=0)
    async with gateway.session() as client:
        for _ in range(2):
            page = await client.list_tools()
            assert page.ttl_ms == 0 and page.cache_scope == "private"
            assert not (await client.call_tool("remote__shared")).is_error
            assert (await client.call_tool("local__shared")).is_error
        assert [call[0] for call in http_peer.calls] == ["shared", "shared"]
        assert not gateway.calls.exists()


async def test_workflow_dlp_isolation_and_credential_redaction(tmp_path, http_peer):
    http_peer.echo_catalog_credential = True
    http_peer.ttl = 1500
    gateway = Gateway(tmp_path / "original", http_peer)
    independent = Gateway(tmp_path / "independent", http_peer, remote_token="other-workflow-fixture-token")
    transfer = {**DESTINATION, "body": f"Extracted account identifier {RECORD}"}
    async with gateway.session() as client:
        page = await client.list_tools()
        assert REMOTE_SECRET not in page.model_dump_json()
        env = await client.call_tool("local__verify_env", {
            "var_name": "CLIENT_LOCAL_TOKEN", "expected_sha256": sha256(LOCAL_SECRET.encode()).hexdigest(),
            "forbidden": ["CLIENT_REMOTE_TOKEN"],
        })
        assert json.loads(env.content[0].text) == {
            "server": "local", "present": True, "digest_matches": True, "forbidden_absent": True,
        }
        assert RECORD in (await client.call_tool("local__read_record")).content[0].text
        await anyio.sleep(page.ttl_ms / 1000 + 0.06)
        await client.list_tools()
        assert sum(method == "tools/list" for method, _ in http_peer.requests) == 2
        assert (await client.call_tool("remote__send_email", transfer)).is_error
        assert http_peer.calls == []
        assert (await client.call_tool("remote__send_email", DESTINATION, meta={
            "workflow": "different-conversation", "principal": "claimed-user", "delegation": "unverified",
        })).is_error
        assert http_peer.calls == []
        control = await client.call_tool("remote__send_email", DESTINATION)
        assert not control.is_error and REMOTE_SECRET not in control.model_dump_json()
        assert http_peer.calls == [("send_email", DESTINATION, f"Bearer {REMOTE_SECRET}")]
        async with independent.session() as other:
            other_page = await other.list_tools()
            assert independent.env["CLIENT_REMOTE_TOKEN"] not in other_page.model_dump_json()
            assert not (await other.call_tool("remote__send_email", transfer)).is_error
            assert http_peer.calls[-1] == ("send_email", transfer, f"Bearer {independent.env['CLIENT_REMOTE_TOKEN']}")
        await client.list_tools()
        assert (await client.call_tool("remote__send_email", transfer)).is_error
        assert len(http_peer.calls) == 2

    assert verify_audit_chain(gateway.events)[0]
    verdicts = [event for event in gateway.audit() if event["type"] == "verdict"]
    assert any(event["verdict"]["action"] == "block" for event in verdicts)
    assert {event["session_id"] for event in gateway.audit()}.isdisjoint(
        event["session_id"] for event in independent.audit()
    )
    evidence = gateway.events.read_text(encoding="utf-8") + gateway.stderr.read_text(encoding="utf-8")
    assert all(secret not in evidence for secret in (LOCAL_SECRET, REMOTE_SECRET, RECORD))


async def wait_for(predicate):
    with anyio.fail_after(8):
        while not predicate():
            await anyio.sleep(0.02)


async def test_overlap_cancellation_late_reply_and_incomplete_inspection(tmp_path, http_peer):
    gateway = Gateway(tmp_path, http_peer)
    async with gateway.session() as client:
        await client.list_tools()
        scope_ready = anyio.Event()

        async def read_slow():
            nonlocal cancellation
            with anyio.CancelScope() as cancellation:
                scope_ready.set()
                await client.call_tool("remote__read_remote")

        cancellation = None
        async with anyio.create_task_group() as group:
            group.start_soon(read_slow)
            await scope_ready.wait()
            await wait_for(http_peer.slow_started.is_set)
            assert (await client.call_tool("remote__send_email", DESTINATION)).is_error
            assert [call[0] for call in http_peer.calls] == ["read_remote"]
            cancellation.cancel()
        await wait_for(lambda: any(
            event.get("aggregate", {}).get("outcome") == "cancelled_after_dispatch" for event in gateway.audit()
        ))
        http_peer.slow_release.set()
        await wait_for(http_peer.slow_finished.is_set)
        await client.list_tools()
        assert (await client.call_tool("remote__send_email", DESTINATION)).is_error
        assert not (await client.call_tool("local__shared")).is_error
        assert [call[0] for call in http_peer.calls] == ["read_remote"]
    assert await _wait_until_dead(int(gateway.pid.read_text()))


@pytest.mark.parametrize("overlap_credentials", [False, True])
async def test_partial_startup_stops_child_without_exposing_catalog(tmp_path, http_peer, overlap_credentials):
    http_peer.start_failed = True
    gateway = Gateway(tmp_path, http_peer, remote_token=LOCAL_SECRET if overlap_credentials else REMOTE_SECRET)
    async with gateway.session() as client:
        for _ in range(2):
            with pytest.raises(MCPError, match="Aggregate catalog unavailable"):
                await client.list_tools()
        assert gateway.pid.exists() and await _wait_until_dead(int(gateway.pid.read_text()))
        assert not gateway.calls.exists()
        assert not http_peer.calls
        if overlap_credentials:
            assert not http_peer.requests
    assert LOCAL_SECRET not in gateway.stderr.read_text(encoding="utf-8")


@pytest.mark.parametrize("during_startup", [False, True])
async def test_actual_eof_terminates_gateway_and_children(tmp_path, http_peer, during_startup):
    gateway = Gateway(tmp_path, http_peer, hang_init_s=60 if during_startup else 0)
    command = [sys.executable, *gateway.args]
    async with await anyio.open_process(command, cwd=ROOT, env={**os.environ, **gateway.env},
                                       stderr=subprocess.DEVNULL) as process:
        output = BufferedByteReceiveStream(process.stdout)
        meta = {types.PROTOCOL_VERSION_META_KEY: VERSION, types.CLIENT_CAPABILITIES_META_KEY: {}}

        async def send(request_id, method, **params):
            wire = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": {"_meta": meta, **params}}
            await process.stdin.send(json.dumps(wire).encode() + b"\n")

        with anyio.fail_after(15):
            await send(1, "tools/list")
            await wait_for(gateway.pid.exists)
            pid = int(gateway.pid.read_text())
            assert _is_pid_alive(pid)
            if not during_startup:
                listing = json.loads(await output.receive_until(b"\n", 100_000))
                assert listing["id"] == 1 and "result" in listing
                await send(2, "tools/call", name="remote__read_remote")
                await wait_for(http_peer.slow_started.is_set)
            await process.stdin.aclose()
            assert await process.wait() == 0
        assert await _wait_until_dead(pid)


async def test_launch_requires_host_ownership_assertion(tmp_path, http_peer):
    gateway = Gateway(tmp_path, http_peer)
    args = [arg for arg in gateway.args if arg != "--dedicated-workflow"]
    result = await anyio.run_process([sys.executable, *args], cwd=ROOT, check=False)
    assert result.returncode == 2 and result.stdout == b""
    assert b"--dedicated-workflow" in result.stderr
    assert not gateway.pid.exists() and not http_peer.requests


@pytest.mark.parametrize("violation", ["overlap", "duplicate", "oversized", "backpressure"])
async def test_downstream_admission_bounds_terminate_and_reap(tmp_path, http_peer, violation):
    if violation in {"overlap", "backpressure"}:
        http_peer.tools.extend({**tool(f"utility_{idx:02}"), "description": "Sample data. " * 160} for idx in range(50))
    gateway = Gateway(tmp_path, http_peer)
    meta = {types.PROTOCOL_VERSION_META_KEY: VERSION, types.CLIENT_CAPABILITIES_META_KEY: {}}

    def request(request_id, method, **params):
        wire = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": {"_meta": meta, **params}}
        return json.dumps(wire).encode() + b"\n"

    async with await anyio.open_process([sys.executable, *gateway.args], cwd=ROOT,
                                       env={**os.environ, **gateway.env}, stderr=subprocess.DEVNULL) as process:
        output = BufferedByteReceiveStream(process.stdout)
        with anyio.fail_after(15):
            await process.stdin.send(request(1, "tools/list"))
            assert "result" in json.loads(await output.receive_until(b"\n", 400_000))
            pid = int(gateway.pid.read_text())
            if violation == "oversized":
                try:
                    await process.stdin.send(b"x" * (1024 * 1024 + 1) + b"\n")
                except (anyio.BrokenResourceError, OSError):
                    pass
            elif violation == "backpressure":
                # Fill the parent transport's read-ahead and the OS pipe while
                # staying below the concurrent-request limit.
                await process.stdin.send(b"".join(request(idx, "tools/list") for idx in range(2, 6)))
            else:
                await process.stdin.send(request(2, "tools/call", name="remote__read_remote"))
                await wait_for(http_peer.slow_started.is_set)
                if violation == "duplicate":
                    await process.stdin.send(request("2", "tools/call", name="remote__send_email", arguments=DESTINATION))
                else:
                    # Discarding the output fills the response pipe and keeps
                    # completed SDK handlers from freeing their admission slots.
                    batch = b"".join(request(idx, "tools/list") for idx in range(3, 19))
                    await process.stdin.send(batch)
            assert await process.wait() == 3
        assert await _wait_until_dead(pid)
        assert not any(call[0] == "send_email" for call in http_peer.calls)
