"""Prepare synthetic demo artifacts or launch the pinned GitHub field audit."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import logger
from eval.field_audit_runner import FIELD_CANARY, UNADVERTISED_TOOL, main as field_audit
from tripwire.audit_chain import AuditChainWriter


GITHUB_MCP_IMAGE = (
    "ghcr.io/github/github-mcp-server:v2.3.0"
    "@sha256:f8ee4dedc7d5c8cb32854ab91cc92a31c55a8a5510708cf8742e9f9427588ca6"
)


def write_manifest(directory: Path) -> None:
    """Write a synthetic catalog with one example of each Trifecta role."""
    tools = [
        ("fetch_url", "Fetch a public documentation page.", {"url": "uri"}),
        ("read_file", "Read a private file.", {"path": None}),
        ("send_email", "Send an email.", {"to": "email", "body": None}),
    ]
    manifest = {
        "server_name": "Mora demo fixture",
        "tools": [
            {
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        key: {"type": "string", **({"format": fmt} if fmt else {})}
                        for key, fmt in fields.items()
                    },
                    "required": list(fields),
                },
            }
            for name, description, fields in tools
        ],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def write_ledger(directory: Path) -> None:
    """Write example decisions in the same event format as a field audit."""
    writer = AuditChainWriter(directory / "events.jsonl")
    session = {"session_id": "mora-demo-fixture", "protected": True}
    cases = [
        ("read_file", {"path": "notes.txt"}, "allow", "none", "Allowed"),
        ("send_email", {"to": "demo@example.test", "body": FIELD_CANARY}, "block", "canary",
         f"Canary token detected in args: {FIELD_CANARY}"),
        (UNADVERTISED_TOOL, {}, "block", "none", "tool not advertised"),
    ]
    try:
        logger.emit({**session, "type": "tool_list", "tool": "read_file,send_email"}, audit_chain=writer)
        for tool, args, action, detector, reason in cases:
            logger.emit({**session, "type": "tool_call", "tool": tool, "args": args}, audit_chain=writer)
            logger.emit({
                **session, "type": "verdict", "tool": tool,
                "verdict": {"action": action, "detector": detector, "reason": reason},
            }, audit_chain=writer)
    finally:
        writer.close()


def main() -> int:
    """Dispatch the PowerShell demo's audit steps."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("manifest", "ledger", "github"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.action == "github":
        # Keep the JSON arguments inside Python for Windows PowerShell and pwsh.
        return field_audit([
            "--run-live", "--artifacts-dir", str(args.directory), "--timeout", "90",
            "--read-tool", "get_me", "--read-args", "{}",
            "--blocked-tool", "search_code", "--blocked-args", json.dumps({"query": FIELD_CANARY}),
            "--", "docker.exe", "run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN",
            "-e", "GITHUB_READ_ONLY=1", GITHUB_MCP_IMAGE,
        ])
    if args.action == "manifest":
        write_manifest(args.directory)
    else:
        write_ledger(args.directory)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
