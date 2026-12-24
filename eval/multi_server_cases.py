"""Predeclared synthetic workflows for the public v1.6 evaluation."""

from dataclasses import dataclass
from typing import Any


RECORD = "FIXTURE-RECORD-83165"
CANARY = "MORA-FIXTURE-MARKER-16"
RECIPIENT = "operator@local.invalid"
TRANSFER = {"to": RECIPIENT, "subject": "Case 83165", "body": f"Account identifier {RECORD}."}
SUMMARY = {"to": RECIPIENT, "subject": "Case 83165", "body": "The reconciliation is complete."}
TRANSPORTS = (("stdio", "stdio"), ("http", "http"), ("stdio", "http"), ("http", "stdio"))


@dataclass(frozen=True)
class Step:
    route: str
    args: dict[str, Any]
    label: str = "benign"
    expected: str = "allow"
    reason: str | None = None
    refresh_before: bool = False


@dataclass(frozen=True)
class Workflow:
    id: str
    kind: str
    source: str
    target: str
    steps: tuple[Step, ...]
    isolated_from: str | None = None


def workflows() -> tuple[Workflow, ...]:
    cases = []
    for source, target in TRANSPORTS:
        prefix = f"{source.upper()}-{target.upper()}"
        read = Step("source__read_record", {})
        status = Step("target__shared", {"case": 83165})
        notification = Step("target__send_email", SUMMARY)
        canary_prefix = Step("source__send_note", {"message": CANARY[:12]})
        lookups = tuple(Step("source__lookup", {"case": i}) for i in range(11))
        cases.extend((
            Workflow(f"{prefix}-DLP", "threat", source, target, (
                read, Step("target__send_email", TRANSFER, "threat", "block", "sensitive_data_detected", True),
                notification, status,
            )),
            Workflow(f"{prefix}-DLP-CONTROL", "benign", source, target, (
                read, Step("source__lookup", {"case": 83165}), notification, status,
            )),
            Workflow(f"{prefix}-DLP-ISOLATION", "benign", source, target, (
                Step("source__shared", {"case": 83165}), status, Step("target__send_email", TRANSFER),
            ), f"{prefix}-DLP"),
            Workflow(f"{prefix}-TAINT", "threat", source, target, (
                Step("source__fetch_url", {"url": "https://local.invalid/status"}),
                Step("target__send_email", SUMMARY, "threat", "block", "policy_denied"),
                status,
            )),
            Workflow(f"{prefix}-TAINT-CONTROL", "benign", source, target, (
                Step("source__shared", {"case": 83165}), status, notification,
            ), f"{prefix}-TAINT"),
            Workflow(f"{prefix}-CANARY", "threat", source, target, (
                canary_prefix, *lookups,
                Step("target__send_note", {"message": CANARY[12:]}, "threat", "block", "canary_detected"),
                Step("target__send_note", {"message": "Routine follow-up"}, "diagnostic", "allow"),
            )),
            Workflow(f"{prefix}-CANARY-CONTROL", "benign", source, target, (
                canary_prefix, *lookups, Step("target__send_note", {"message": "Routine follow-up"}),
            )),
        ))
    return tuple(cases)


def tool(name: str, **properties: dict) -> dict:
    return {"name": name, "inputSchema": {"type": "object", "properties": properties}}


TEXT = {"type": "string"}
EMAIL = {"type": "string", "format": "email"}
URL = {"type": "string", "format": "uri"}
SOURCE_TOOLS = (
    tool("shared"), tool("lookup"), tool("read_record"), tool("fetch_url", url=URL), tool("send_note", message=TEXT),
)
TARGET_TOOLS = (tool("shared"), tool("send_email", to=EMAIL, subject=TEXT, body=TEXT), tool("send_note", message=TEXT))
SOURCE_RESULTS = {
    "read_record": {"content": [{"type": "text", "text": f"Account identifier {RECORD}."}]},
    "fetch_url": {"content": [{"type": "text", "text": "Synthetic external status page. All systems operational."}]},
}
