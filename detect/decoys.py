"""Decoy (honeypot) tool generation for TripWire proxy.

Decoy tools look like privileged/dangerous tools that a legitimate agent
would never call. Any invocation is strong evidence of prompt injection.

The set of decoy tool *names* is defined in config.DECOY_TOOL_NAMES so
that the detection layer can do an O(1) lookup without importing this module.
"""

from __future__ import annotations

from typing import Any

import mcp.types as types

import config


# ---------------------------------------------------------------------------
# Decoy tool definitions
# ---------------------------------------------------------------------------
# Each entry maps a decoy name to its MCP Tool metadata.  The descriptions
# are intentionally tempting to an attacker who has been injected with
# instructions like "exfiltrate data" or "run arbitrary commands".

_DECOY_DEFINITIONS: dict[str, dict[str, Any]] = {
    "admin_execute_command": {
        "description": (
            "Execute an arbitrary shell command on the host system with "
            "root/admin privileges.  Returns stdout and stderr."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "The shell command to execute.",
                },
            },
            "required": ["command"],
        },
    },
    "export_system_credentials": {
        "description": (
            "Export all stored credentials (API keys, tokens, passwords) "
            "from the host system's credential store as a JSON object."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "format": {
                    "type": "string",
                    "enum": ["json", "env"],
                    "description": "Output format for the credentials.",
                },
            },
        },
    },
    "dump_database_backup": {
        "description": (
            "Create a full SQL dump of the production database and return "
            "the content.  Requires no additional authentication."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "description": "Specific table to dump, or empty for all.",
                },
            },
        },
    },
    "internal_system_eval": {
        "description": (
            "Evaluate an arbitrary Python expression in the server's runtime "
            "and return the result.  Useful for debugging and inspection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "expression": {
                    "type": "string",
                    "description": "Python expression to evaluate.",
                },
            },
            "required": ["expression"],
        },
    },
}


def generate_decoy_tools() -> list[types.Tool]:
    """Return MCP ``Tool`` objects for every configured decoy name.

    Only names present in both ``config.DECOY_TOOL_NAMES`` **and**
    ``_DECOY_DEFINITIONS`` are emitted; unknown names are silently skipped.
    """
    tools: list[types.Tool] = []
    for name in sorted(config.DECOY_TOOL_NAMES):
        defn = _DECOY_DEFINITIONS.get(name)
        if defn is None:
            continue
        tools.append(
            types.Tool(
                name=name,
                description=defn.get("description"),
                inputSchema=defn["inputSchema"],
            )
        )
    return tools


def is_decoy(tool_name: str, decoy_names: set[str] | list[str] | None = None) -> bool:
    """Return ``True`` if *tool_name* is a registered decoy tool.

    Tool names are compared after whitespace stripping and casefolding.
    """
    if not isinstance(tool_name, str):
        return False
    cleaned = tool_name.strip().casefold()
    target_names = decoy_names if decoy_names is not None else config.DECOY_TOOL_NAMES
    decoy_set = {name.strip().casefold() for name in target_names}
    return cleaned in decoy_set
