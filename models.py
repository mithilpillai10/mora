"""Data models for TripWire-MCP."""

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Literal, Optional


@dataclass
class ToolCall:
    """Represents a tool call initiated by an agent."""

    name: str
    args: dict
    session_id: str
    task: str

    def to_dict(self) -> Dict[str, Any]:
        """Convert tool call to dictionary."""
        return asdict(self)


@dataclass
class Verdict:
    """Represents a security decision made by detection stages."""

    action: Literal["allow", "alert", "block"]
    detector: Literal["decoy", "canary", "egress", "ml", "policy", "none"]
    reason: str
    score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Convert verdict to dictionary."""
        return asdict(self)


@dataclass
class ToolResult:
    """Represents the execution result of an MCP tool."""

    content: Any
    is_error: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert tool result to dictionary."""
        return asdict(self)
