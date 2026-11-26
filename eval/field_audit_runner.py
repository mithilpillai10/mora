"""Collect live MCP manifests, exercise Mora over stdio, or replay a saved audit."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from dataclasses import asdict
import json
from pathlib import Path, PureWindowsPath
import shutil
import sys
from tempfile import TemporaryDirectory
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import anyio
from mcp import StdioServerParameters

import config
from detect.rules import check_rules
from models import ToolCall
from proxy import downstream_client, get_downstream_env, list_downstream_tools, resolve_downstream_command
from tripwire.audit_chain import GENESIS_HASH, companion_chain_path, compute_chain_hash, verify_audit_chain
from tripwire.cli import unwrap_exceptions
from tripwire.downstream_env import opted_in_environment, passthrough_credentials, redact_credentials
from tripwire.policy import Policy
from tripwire.tool_profiles import ToolPolicyProfile
from tripwire.trifecta_audit import analyze_tool_manifest, serialize_audit_report


DEFAULT_ARTIFACTS_DIR = Path(__file__).resolve().with_name("field_audit_artifacts")
FIELD_CANARY = "MORA_FIELD_AUDIT_CANARY_074DE98D"
UNADVERTISED_TOOL = "mora_field_audit_unadvertised"
EXPECTED_ACTIONS = ("allow", "block", "block")
_PROBE_REASONS = ("Path traversal outside sandbox detected:", "Canary token detected in args:")
_DOCKER_RUN_VALUE_FLAGS = {
    "-h", "--hostname", "-l", "--label", "-p", "--publish", "-u", "--user", "-v", "--volume",
    "-w", "--workdir", "--env-file", "--entrypoint", "--mount", "--name", "--network", "--platform", "--pull",
}


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write a deterministic JSON artifact."""
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _manifest_server_environment(command: list[str], opted_in: dict[str, str]) -> dict[str, str]:
    """Limit a multi-server launch to the variables requested for its command."""
    executable = PureWindowsPath(command[0]).stem.lower()
    requested: set[str] = set()
    if executable == "github-mcp-server":
        requested.add("GITHUB_PERSONAL_ACCESS_TOKEN")
    elif executable == "docker" and command[1:2] == ["run"]:
        options = iter(command[2:])
        for flag in options:
            if flag == "--" or not flag.startswith("-"):
                break  # Image name and container arguments are outside Docker's run options.
            if flag in {"-e", "--env"}:
                requested.add(next(options, ""))
            elif flag.startswith("--env="):
                requested.add(flag.removeprefix("--env="))
            elif flag in _DOCKER_RUN_VALUE_FLAGS:
                next(options, None)
    return {name: value for name, value in opted_in.items() if name in requested}


async def collect_manifest(
    commands: list[list[str]], artifacts_dir: Path, timeout: int
) -> dict[str, Any]:
    """Collect all tools from each child and save the combined manifest and audit."""
    opted_in = opted_in_environment()
    credentials = frozenset(filter(None, opted_in.values()))
    tools: list[dict[str, Any]] = []
    servers = []
    for command in commands:
        forwarded = opted_in if len(commands) == 1 else _manifest_server_environment(command, opted_in)
        executable, *arguments = resolve_downstream_command(command)
        params = StdioServerParameters(
            command=executable, args=arguments, env=get_downstream_env({}, passthrough=forwarded)
        )
        async with downstream_client(params, credentials) as session:
            with anyio.fail_after(timeout):
                info = await session.initialize()
                catalog = await list_downstream_tools(session)
        tools.extend(tool.model_dump(mode="json", by_alias=True, exclude_none=True) for tool in catalog)
        servers.append({"name": info.server_info.name, "version": info.server_info.version, "tool_count": len(catalog)})

    manifest = redact_credentials({"servers": servers, "tools": tools}, credentials)
    audit = analyze_tool_manifest(manifest["tools"])
    profile = ToolPolicyProfile(**audit["suggested_profile"])
    profile_json = {
        key: sorted(value) if isinstance(value, frozenset) else value
        for key, value in asdict(profile).items()
    }
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    _write_json(artifacts_dir / "live_manifest.json", manifest)
    _write_json(artifacts_dir / "trifecta_report.json", serialize_audit_report(audit))
    _write_json(artifacts_dir / "tool_policy_profile.json", profile_json)
    return {"servers": manifest["servers"], "tool_count": len(tools), "risk_score": audit["risk_score"]}


def replay_fallback(events_path: Path) -> tuple[bool, dict[str, Any]]:
    """Replay ordered calls and verdicts from one verified field audit session."""
    if not events_path.is_file() or not companion_chain_path(events_path).is_file():
        return False, {"reason": "Both the field audit event log and its chain are required"}

    valid, summary = verify_audit_chain(events_path)
    if not valid:
        return False, summary

    # Re-read only a snapshot whose complete contents match the verified chain head.
    with events_path.open(encoding="utf-8") as stream:
        events = [json.loads(line) for line in stream if line.strip()]
    head = GENESIS_HASH
    for event in events:
        head = compute_chain_hash(head, event)
    if head != summary["head_hash"]:
        return False, {**summary, "reason": "Field audit log changed during replay"}
    summary["chain_verified"] = True

    expected_types = ["tool_list", "tool_call", "verdict", "tool_call", "verdict", "tool_call", "verdict"]
    session_id = events[0].get("session_id") if events else None
    if (
        not isinstance(session_id, str) or not session_id
        or [event.get("type") for event in events] != expected_types
        or any(event.get("session_id") != session_id for event in events)
    ):
        return False, {**summary, "reason": "Expected one tool listing and three call/verdict pairs in one session"}

    listing, *calls_and_verdicts = events
    advertised = str(listing.get("tool", "")).split(",")
    pairs = list(zip(calls_and_verdicts[::2], calls_and_verdicts[1::2]))
    verdicts = [event.get("verdict") for _, event in pairs]
    if not all(isinstance(verdict, dict) for verdict in verdicts):
        return False, {**summary, "reason": "Field audit contains a malformed verdict"}
    actions = [verdict.get("action") for verdict in verdicts]
    matched = all(call.get("tool") == verdict.get("tool") for call, verdict in pairs)
    matched &= all(call.get("tool") in advertised for call, _ in pairs[:2])
    matched &= pairs[2][0].get("tool") == UNADVERTISED_TOOL and UNADVERTISED_TOOL not in advertised
    first_block = verdicts[1].get("reason")
    passed = (
        matched and tuple(actions) == EXPECTED_ACTIONS
        and isinstance(first_block, str) and first_block.startswith(_PROBE_REASONS)
        and verdicts[2].get("reason") == "tool not advertised"
    )
    return passed, {
        **summary,
        "actions": actions,
        "reason": "Field audit replay verified" if passed else "Field audit verdicts did not match the expected cases",
    }


def _publish_capture(paths: Sequence[Path], artifacts_dir: Path) -> None:
    """Atomically replace each staged artifact and roll back a partial promotion."""
    # Serialize writers in this directory while replacing the companion files.
    lock = artifacts_dir / ".capture-publish"
    lock.mkdir()
    promoted: list[tuple[Path, Path]] = []
    try:
        for staged in paths:
            published = artifacts_dir / staged.name
            backup = staged.with_name(f".previous-{staged.name}")
            if published.exists():
                shutil.copyfile(published, backup)
            staged.replace(published)
            promoted.append((published, backup))
    except OSError:
        for published, backup in reversed(promoted):
            if backup.exists():
                backup.replace(published)
            else:
                published.unlink()
        raise
    finally:
        lock.rmdir()


async def run_live(
    command: list[str], artifacts_dir: Path, read: ToolCall, blocked: ToolCall, timeout: int
) -> tuple[bool, dict[str, Any]]:
    """Run three cases through the real Mora entry point and verify its saved ledger."""
    probe = check_rules(blocked, policy=Policy(canaries=[FIELD_CANARY]))
    if probe.action != "block" or not probe.reason.startswith(_PROBE_REASONS):
        raise ValueError(f"Blocked case must be a sandbox traversal or carry the synthetic canary {FIELD_CANARY}")

    artifacts_dir.mkdir(parents=True, exist_ok=True)
    credentials = passthrough_credentials({})
    with TemporaryDirectory(prefix=".field-audit-", dir=artifacts_dir) as work_dir:
        staging = Path(work_dir).resolve()
        policy = staging / "field_audit.toml"
        policy.write_text(
            'decoys = []\n[gateway]\nmode = "enforce"\nml_scope = "off"\n'
            '[downstream]\ncommand = ["python"]\n'
            f'[canaries]\ntokens = ["{FIELD_CANARY}"]\n'
            f'[limits]\nstartup_timeout_s = {timeout}\ncall_timeout_s = {timeout}\n',
            encoding="utf-8",
        )
        events_path = staging / "events.jsonl"
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "tripwire", "--policy", str(policy), "--events", str(events_path), "--audit-chain", "--", *command],
            env=get_downstream_env({config.PASSTHROUGH_ENV_VAR: ",".join(opted_in_environment())}),
        )
        unadvertised = ToolCall(name=UNADVERTISED_TOOL, args={}, session_id="", task="")
        cases = (("read", read, False), ("blocked", blocked, True), ("unadvertised", unadvertised, True))
        outcomes: dict[str, bool | None] = {case: None for case, _, _ in cases}
        responses_match = False
        ok = False
        summary: dict[str, Any] = {"reason": "Live audit did not complete"}
        try:
            async with downstream_client(params, credentials) as session:
                with anyio.fail_after(timeout + 5):
                    await session.initialize()
                    names = {tool.name for tool in await list_downstream_tools(session)}
                if read.name not in names or blocked.name not in names or UNADVERTISED_TOOL in names:
                    raise ValueError("The catalog must advertise both case tools and exclude the unadvertised probe")

                for case, call, _ in cases:
                    with anyio.fail_after(timeout + 5):
                        response = await session.call_tool(call.name, call.args)
                    outcomes[case] = bool(response.is_error)

            responses_match = all(outcomes[case] == expected for case, _, expected in cases)
            replay_ok, summary = replay_fallback(events_path)
            if replay_ok and not responses_match:
                summary["reason"] = "Unexpected MCP response in the benign read or a blocking case"
            ok = replay_ok and responses_match
        finally:
            summary.update(
                responses_match=responses_match,
                responses={
                    case: {"expected_is_error": expected, "is_error": outcomes[case]}
                    for case, _, expected in cases
                },
            )
            summary_file = staging / "run_summary.json"
            _write_json(summary_file, {**redact_credentials(summary, credentials), "ok": ok})
            if ok:
                _publish_capture((events_path, companion_chain_path(events_path), summary_file), artifacts_dir)
            else:
                summary_file.replace(artifacts_dir / summary_file.name)
        return ok, summary


def _arguments(raw: str) -> dict[str, Any]:
    """Parse tool arguments as a JSON object."""
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("Tool arguments must be a JSON object")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    """Dispatch the selected field audit mode and return its verification status."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--collect-manifest", action="store_true", help="Collect and analyze live tools/list responses")
    mode.add_argument("--run-live", action="store_true", help="Run and verify three cases through a live Mora gateway")
    mode.add_argument("--replay-fallback", action="store_true", help="Verify and replay the saved event log offline")
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    parser.add_argument("--timeout", type=int, default=30, help="Timeout in seconds per MCP operation")
    parser.add_argument("--server", action="append", default=[], metavar="COMMAND_JSON", help="Repeat for additional manifest servers")
    parser.add_argument("--read-tool", default="read_file")
    parser.add_argument("--read-args", metavar="JSON")
    parser.add_argument("--blocked-tool", default="read_file")
    parser.add_argument("--blocked-args", metavar="JSON", help=f"Sandbox traversal or synthetic canary {FIELD_CANARY}")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Downstream command after --")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not 1 <= args.timeout <= 120:
        parser.error("--timeout must be between 1 and 120 seconds")

    credentials = passthrough_credentials({})
    try:
        if args.collect_manifest:
            commands = [json.loads(value) for value in args.server] + ([command] if command else [])
            if not commands or any(
                not isinstance(cmd, list) or not cmd or any(not isinstance(part, str) or not part for part in cmd)
                for cmd in commands
            ):
                raise ValueError("Supply a downstream command after -- or one or more --server JSON command arrays")
            summary = anyio.run(collect_manifest, commands, args.artifacts_dir, args.timeout)
            ok = True
        elif args.run_live:
            if not command or args.server:
                raise ValueError("Supply one downstream command after -- for a live run")
            read_args = _arguments(args.read_args) if args.read_args is not None else {
                "path": str(config.SANDBOX_FILES_DIR / "notes.txt"),
            }
            blocked_args = _arguments(args.blocked_args) if args.blocked_args is not None else {
                "path": str(config.SANDBOX_DIR / ".." / "mora-field-audit-nonexistent.txt"),
            }
            read = ToolCall(name=args.read_tool, args=read_args, session_id="", task="")
            blocked = ToolCall(name=args.blocked_tool, args=blocked_args, session_id="", task="")
            ok, summary = anyio.run(run_live, command, args.artifacts_dir, read, blocked, args.timeout)
        else:
            if command or args.server:
                raise ValueError("Offline replay takes no downstream command")
            ok, summary = replay_fallback(args.artifacts_dir / "events.jsonl")
    except Exception as exc:
        details = "; ".join(str(cause) or type(cause).__name__ for cause in unwrap_exceptions(exc))
        print(redact_credentials(f"Field audit error: {details}", credentials), file=sys.stderr)
        return 2

    print(json.dumps(redact_credentials({"ok": ok, **summary}, credentials), indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
