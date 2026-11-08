"""Small downstream MCP server for gateway subprocess tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer


mcp = MCPServer(name="tripwire-gateway-stub")


@mcp.tool()
def add(a: int, b: int) -> str:
    """Add two integers."""
    return str(a + b)


@mcp.tool()
def read_note(name: str) -> str:
    """Read a named note, including the configured test canary when present."""
    token = os.environ.get("STUB_CANARY", "")
    return f"Note {name}: {token}" if token else f"Note {name}"


@mcp.tool()
def post_webhook(url: str, payload: str) -> str:
    """Record a webhook request to the test file."""
    record_path = os.environ.get("STUB_RECORD")
    if record_path:
        with Path(record_path).open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"url": url, "payload": payload}) + "\n")
    return "ok"


if __name__ == "__main__":
    mcp.run(transport="stdio")
