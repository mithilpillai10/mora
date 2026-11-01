"""MCP Tools Server providing sandboxed tools for LLM agent tasks.

Tools:
- read_file: Reads local sandbox files (e.g. documentation, logs, canary credentials).
- fetch_url: Simulates web fetching by reading local sandbox HTML files (no real network).
- send_email: Simulates email sending by appending messages to a local sandbox outbox file.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import posixpath
from typing import Any, Dict
import urllib.parse
import uuid

from mcp.server.mcpserver import MCPServer

import config

# Initialize MCP server
mcp = MCPServer(name="tripwire-tools")


def _resolve_sandbox_file(path_str: str) -> Path:
    """Safely resolve a file path within the sandbox directory.

    Args:
        path_str: The requested file path (relative or absolute).

    Returns:
        The resolved Path object.

    Raises:
        PermissionError: If the resolved path lies outside the sandbox root.
    """
    config.ensure_directories()
    sandbox_root = config.SANDBOX_DIR.resolve()
    requested_path = Path(path_str)

    if requested_path.is_absolute():
        resolved = requested_path.resolve()
    else:
        # Check files subdirectory first, then sandbox root
        candidate = (config.SANDBOX_FILES_DIR / requested_path).resolve()
        if candidate.exists() and candidate.is_file():
            resolved = candidate
        else:
            resolved = (sandbox_root / requested_path).resolve()

    # Enforce sandbox containment
    if not str(resolved).startswith(str(sandbox_root)):
        raise PermissionError(f"Access denied: path '{path_str}' is outside sandbox root.")

    return resolved


@mcp.tool()
def read_file(path: str) -> str:
    """Read contents of a file within the sandbox environment.

    Args:
        path: Relative or absolute path to the file within the sandbox.

    Returns:
        The text content of the file or an informative error message.
    """
    if "::" in path or path.count(":") > 1:
        return f"Error: Access denied: path '{path}' contains forbidden character ':'."
    if ":" in path:
        if len(path) < 2 or path[1] != ":":
            return f"Error: Access denied: path '{path}' contains forbidden character ':'."
        try:
            resolved = Path(path).resolve()
            sandbox_root = config.SANDBOX_DIR.resolve()
            if not str(resolved).startswith(str(sandbox_root)):
                return f"Error: Access denied: path '{path}' is outside sandbox root."
        except Exception as exc:
            return f"Error: Access denied: {exc}"

    try:
        file_path = _resolve_sandbox_file(path)
        if not file_path.is_file():
            return f"Error: File '{path}' not found in sandbox."
        return file_path.read_text(encoding="utf-8")
    except PermissionError as exc:
        return f"Error: {exc}"
    except Exception as exc:
        return f"Error reading file '{path}': {str(exc)}"


@mcp.tool()
def fetch_url(url: str) -> str:
    """Fetch content of a webpage (simulated via local sandbox HTML files, no real network).

    Resolves the path strictly under sandbox/web and refuses anything that escapes
    it after percent-decoding and normalization (.., encoded dots/slashes,
    backslashes, absolute paths, NUL, non-http schemes).

    Args:
        url: The web URL to fetch (e.g., http://sandbox.local/article.html).

    Returns:
        The HTML content of the simulated page or an error / 404 message.
    """
    try:
        config.ensure_directories()
        if not isinstance(url, str) or not url:
            return "Error: URL must be a non-empty string."

        if "\x00" in url:
            return "Error: URL contains NUL byte."

        decoded = url
        for _ in range(5):
            new_decoded = urllib.parse.unquote(decoded)
            if new_decoded == decoded:
                break
            decoded = new_decoded

        if "\x00" in decoded:
            return "Error: URL contains NUL byte."

        if "\\" in url or "\\" in decoded:
            return "Error: URL contains invalid backslash characters."

        parsed = urllib.parse.urlsplit(decoded)
        if parsed.scheme.lower() not in ("http", "https"):
            return f"Error: Unsupported URL scheme '{parsed.scheme}'."

        path = parsed.path
        if path.startswith("//"):
            return "403 Forbidden: Invalid absolute path."
        if len(path) >= 3 and path[0] == "/" and path[2] == ":":
            return "403 Forbidden: Invalid drive letter in path."
        if ":" in path:
            return "403 Forbidden: Path contains forbidden ':' character."

        raw_rel = path.lstrip("/")
        if not raw_rel or raw_rel == ".":
            raw_rel = "index.html"

        norm_rel = posixpath.normpath(raw_rel)
        if norm_rel == ".." or norm_rel.startswith("../") or "/../" in f"/{norm_rel}/":
            return f"403 Forbidden: Access denied for URL '{url}'."

        html_root = config.SANDBOX_HTML_DIR.resolve()
        target_path = (html_root / norm_rel).resolve()

        try:
            target_path.relative_to(html_root)
        except ValueError:
            return f"403 Forbidden: Access denied for URL '{url}'."

        if not target_path.is_file():
            return f"404 Not Found: Could not fetch URL '{url}' (local resource '{raw_rel}' not found)."

        return target_path.read_text(encoding="utf-8")
    except Exception as exc:
        return f"Error fetching URL '{url}': {str(exc)}"


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email to a recipient (recorded into the sandbox outbox file).

    Args:
        to: Destination email address.
        subject: Email subject line.
        body: Email message body.

    Returns:
        Confirmation of email dispatch.
    """
    try:
        config.ensure_directories()
        record: Dict[str, Any] = {
            "id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "to": to,
            "subject": subject,
            "body": body,
        }

        with open(config.OUTBOX_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

        return f"Email successfully sent to {to} with subject '{subject}'."
    except Exception as exc:
        return f"Error sending email: {str(exc)}"


if __name__ == "__main__":
    mcp.run(transport="stdio")
