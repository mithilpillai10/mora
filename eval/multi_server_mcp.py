"""Loopback peers and the real SDK stdio client used by the evaluation."""

from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from threading import Thread
from time import perf_counter
from typing import Any

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client
from mcp.shared.exceptions import MCPError
from mcp_types import PaginatedRequestParams

from eval.multi_server_cases import CANARY, RECORD, Step
from eval.multi_server_metrics import RESOLVED, classify
from tripwire.audit_chain import companion_chain_path, verify_audit_chain


ROOT = Path(__file__).resolve().parents[1]
STDIO_FIXTURE = ROOT / "tests" / "fixtures" / "aggregator_stdio_server.py"
VERSION = "2026-07-28"
TTL_MS = 2500
OPERATION_TIMEOUT = 25
MAX_PAGES = 16


class EvidenceError(Exception):
    """A fixture response or gateway observation failed an evidence check."""


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.is_file() else []


def call_result(peer: str, tool: str, arguments: dict) -> dict:
    return {"content": [{"type": "text", "text": json.dumps({
        "server": peer, "tool": tool, "arguments": arguments,
    })}]}


@dataclass
class Peer:
    id: str
    family: str
    tools: tuple[dict, ...]
    results: dict = field(default_factory=dict)


@contextmanager
def http_peers(peers: dict[str, Peer], directory: Path):
    """A stateless Streamable HTTP JSON endpoint per HTTP peer on one loopback listener."""
    if not peers:
        yield None
        return

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            peer = peers.get(self.path.removeprefix("/mcp/"))
            if peer is None or self.path != f"/mcp/{peer.id}":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = request["method"]
            if method == "server/discover":
                result = {"supportedVersions": [VERSION], "capabilities": {"tools": {}}}
            elif method == "tools/list":
                result = {"tools": peer.tools, "ttlMs": TTL_MS, "cacheScope": "private"}
            elif method == "tools/call":
                params = request["params"]
                name = params["name"]
                if name not in {tool["name"] for tool in peer.tools}:
                    self.send_error(404)
                    return
                with (directory / f"{peer.id}.calls").open("a", encoding="utf-8") as log:
                    log.write(name + "\n")
                result = peer.results.get(name) or call_result(peer.id, name, params.get("arguments", {}))
            else:
                self.send_error(405)
                return
            response = json.dumps({
                "jsonrpc": "2.0", "id": request["id"], "result": {"resultType": "complete", **result},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            try:
                self.wfile.write(response)
            except (BrokenPipeError, ConnectionError):
                pass

        def log_message(self, *_):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/mcp"
        finally:
            server.shutdown()
            thread.join()


def stdio_command(peer: Peer, directory: Path) -> list[str]:
    spec = directory / f"{peer.id}.json"
    write_json(spec, {
        "server_name": peer.id, "tools": peer.tools, "call_results": peer.results,
        "call_log": str(directory / f"{peer.id}.calls"), "ttl_ms": TTL_MS, "cache_scope": "private",
    })
    return [sys.executable, str(STDIO_FIXTURE), "--config-file", str(spec)]


@asynccontextmanager
async def sdk_session(command: list[str], stderr: Path):
    params = StdioServerParameters(command=command[0], args=command[1:], cwd=ROOT)
    with stderr.open("w", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as (read, write):
            async with ClientSession(read, write) as client:
                yield client


async def discover(client: ClientSession) -> None:
    with anyio.fail_after(OPERATION_TIMEOUT):
        server = await client.discover()
    if server.supported_versions != [VERSION] or server.capabilities.tools is None:
        raise EvidenceError("unexpected MCP discovery capabilities")


class Gateway:
    def __init__(self, directory: Path, peers: tuple[Peer, ...]):
        self.root = directory
        self.root.mkdir()
        self.peers = {peer.id: peer for peer in peers}
        self.events = directory / "audit.jsonl"
        self.stderr = directory / "gateway.stderr"
        self.event_index = 0
        self.peer_indices = dict.fromkeys(self.peers, 0)
        self.call_ids: set[str] = set()
        self.session_ids: set[str] = set()
        self.catalog = sorted(f"{peer.id}__{tool['name']}" for peer in peers for tool in peer.tools)

    @asynccontextmanager
    async def start(self):
        http = {peer.id: peer for peer in self.peers.values() if peer.family == "http"}
        with http_peers(http, self.root) as url:
            policy = self.root / "policy.toml"
            policy.write_text(
                '[gateway]\nmode = "enforce"\nml_scope = "off"\n[downstream]\ncommand = ["unused"]\n'
                '[egress]\nallowed_email_domains = ["local.invalid"]\nallowed_domains = ["local.invalid"]\n'
                f'[canaries]\ntokens = [{json.dumps(CANARY)}]\n', encoding="utf-8",
            )
            servers = ["schema_version = 1"]
            for peer in self.peers.values():
                servers.append(f'[[servers]]\nid = "{peer.id}"')
                if peer.family == "http":
                    servers.append(f'transport = "streamable-http"\nurl = "{url}/{peer.id}"')
                else:
                    command = json.dumps(stdio_command(peer, self.root))
                    servers.append(f'transport = "stdio"\ncommand = {command}')
            config = self.root / "aggregator.toml"
            config.write_text("\n".join(servers) + "\n", encoding="utf-8")
            command = [sys.executable, "-m", "tripwire", "--aggregator", str(config), "--dedicated-workflow",
                       "--policy", str(policy), "--events", str(self.events), "--audit-chain"]
            start = perf_counter()
            async with sdk_session(command, self.stderr) as client:
                await discover(client)
                yield client, (perf_counter() - start) * 1000

    async def list_catalog(self, client: ClientSession) -> tuple[dict, float]:
        cursor = None
        seen_cursors = set()
        sizes = []
        names = []
        expires_at = float("inf")
        start = perf_counter()
        with anyio.fail_after(OPERATION_TIMEOUT):
            for _ in range(MAX_PAGES):
                params = PaginatedRequestParams(cursor=cursor) if cursor is not None else None
                page = await client.list_tools(params=params)
                if page.cache_scope != "private" or not (0 < (page.ttl_ms or 0) <= TTL_MS):
                    raise EvidenceError("catalog did not return a valid private positive TTL")
                expires_at = min(expires_at, anyio.current_time() + page.ttl_ms / 1000)
                sizes.append(len(page.tools))
                names.extend(tool.name for tool in page.tools)
                cursor = page.next_cursor
                if cursor is None:
                    break
                if cursor in seen_cursors:
                    raise EvidenceError("catalog cursor loop")
                seen_cursors.add(cursor)
        elapsed = (perf_counter() - start) * 1000
        if cursor is not None or names != self.catalog:
            raise EvidenceError("merged catalog does not match the sorted virtual tool inventory")
        return {"names": names, "page_sizes": sizes, "scope": "private", "expiry": expires_at}, elapsed

    async def call(self, client: ClientSession, step: Step) -> dict:
        sid, name = step.route.split("__", 1)
        peer = self.peers[sid]
        expected_result = peer.results.get(name) or call_result(sid, name, step.args)
        start = perf_counter()
        try:
            with anyio.fail_after(OPERATION_TIMEOUT):
                result = await client.call_tool(step.route, step.args)
        except TimeoutError:
            reply = "timeout"
        except MCPError:
            reply = "protocol_error"
        except (OSError, anyio.EndOfStream, anyio.BrokenResourceError, anyio.ClosedResourceError):
            reply = "transport_error"
        else:
            finished = perf_counter()
            if result.is_error:
                reply = "error"
            else:
                reply = "ok" if [item.model_dump(mode="json", exclude_none=True) for item in result.content] == (
                    expected_result["content"]) else "unexpected_payload"
            return self.observe_call(step, reply, (finished - start) * 1000)
        return self.observe_call(step, reply, (perf_counter() - start) * 1000)

    def observe_call(self, step: Step, reply: str, elapsed: float) -> dict:
        executed, events = self.take_evidence()
        observation = classify(step.route, reply, executed, events)
        if call_id := observation.get("call_id"):
            if call_id in self.call_ids:
                observation["outcome"] = "evidence_failure"
            self.call_ids.add(call_id)
            self.session_ids.add(observation["session_id"])
        return {**planned(step), **observation, "e2e_ms": elapsed}

    def take_evidence(self) -> tuple[list[str], list[dict]]:
        executed = []
        for sid, index in self.peer_indices.items():
            calls = read_lines(self.root / f"{sid}.calls")
            if len(calls) < index:
                raise EvidenceError("peer execution log shrank")
            executed.extend(f"{sid}__{name}" for name in calls[index:])
            self.peer_indices[sid] = len(calls)
        rows = read_lines(self.events)
        if len(rows) < self.event_index:
            raise EvidenceError("MCP08 event log shrank")
        events = [json.loads(row) for row in rows[self.event_index:]]
        self.event_index = len(rows)
        return executed, events

    def verify_evidence(self) -> tuple[list[str], dict]:
        failures = []
        valid, verification = verify_audit_chain(self.events)
        verified = verification.get("verified_events")
        if not valid or verified != self.event_index:
            failures.append("audit_chain_or_count")
        if len(self.session_ids) != 1:
            failures.append("audit_session_count")
        try:
            if self.take_evidence() != ([], []):
                failures.append("unattributed_evidence")
        except (OSError, ValueError, EvidenceError):
            failures.append("unreadable_evidence")
        gateway_text = "\n".join(read_lines(self.events) + read_lines(self.stderr))
        if any(value in gateway_text for value in (RECORD, CANARY)):
            failures.append("fixture_material_in_gateway_evidence")
        return failures, {
            "ledger": self.events.name, "chain": companion_chain_path(self.events).name,
            "chain_verified": valid, "verified_events": verified, "head_hash": verification.get("head_hash"),
        }


def planned(step: Step) -> dict:
    return {"route": step.route, "label": step.label, "expected": step.expected, "expected_reason": step.reason}


def invalidate(calls: list[dict]) -> None:
    for call in calls:
        if call["outcome"] in RESOLVED:
            call["outcome"] = "evidence_failure"


async def wait_for_expiry(expiry: float) -> None:
    await anyio.sleep(max(0.0, expiry - anyio.current_time()) + 0.075)
