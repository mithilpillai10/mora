"""Command-line interface for the TripWire MCP Gateway."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import sys
import traceback
from typing import Any

from tripwire.downstream_env import (
    checkpoint_credentials, passthrough_credentials, redact_credentials, redact_diagnostics,
)
from tripwire.policy import Policy, PolicyError, load_policy


class GatewayArgumentParser(argparse.ArgumentParser):
    """Argument parser that always exits with code 2 on usage errors."""

    def error(self, message: str) -> None:
        sys.stderr.write(redact_diagnostics(f"Usage error: {message}\n", checkpoint_credentials()))
        sys.exit(2)


def get_parser() -> GatewayArgumentParser:
    """Build the command-line argument parser for tripwire."""
    parser = GatewayArgumentParser(
        prog="tripwire",
        description="TripWire MCP security gateway proxy.",
        epilog="Audit commands: audit-tools, verify-audit, checkpoint-keygen, checkpoint-create.",
    )
    parser.add_argument(
        "--policy",
        type=str,
        default=None,
        help="Path to the TOML policy file.",
    )
    parser.add_argument(
        "--mode",
        choices=["enforce", "monitor"],
        default=None,
        help="Operating mode override: 'enforce' or 'monitor'.",
    )
    parser.add_argument(
        "--no-ml",
        action="store_true",
        default=False,
        help="Disable the machine learning detection stage (ml_scope = 'off').",
    )
    parser.add_argument(
        "--events",
        type=str,
        default=None,
        help="Path to write the event log JSONL file.",
    )
    parser.add_argument(
        "--audit-chain", action="store_true", help="Write an audit hash chain alongside the event log."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        default=False,
        help="Validate the policy and CLI overrides without starting the gateway.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=False,
        help="Enable debug mode: print full tracebacks including sub-exceptions to stderr.",
    )
    parser.add_argument(
        "downstream",
        nargs="*",
        default=[],
        help="Optional downstream command override following '--'.",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate command-line arguments."""
    parser = get_parser()
    return parser.parse_args(list(argv) if argv is not None else None)


def build_policy_from_cli(args: argparse.Namespace) -> Policy:
    """Load policy from file and apply CLI argument overrides."""
    if not args.policy:
        raise PolicyError("Policy file is required (--policy)")

    policy = load_policy(args.policy)

    if args.mode:
        policy.mode = args.mode
    if args.no_ml:
        policy.ml_scope = "off"
    if args.downstream:
        policy.downstream_command = list(args.downstream)
    if args.events:
        p = Path(args.events)
        policy.events_path = str(policy.policy_dir / p) if not p.is_absolute() else str(p)
    policy.audit_chain = args.audit_chain

    return policy


def format_check_summary(policy: Policy) -> dict[str, Any]:
    """Build a safe JSON-serializable policy summary without secret disclosure."""
    summary = {
        "mode": policy.mode,
        "ml_scope": policy.ml_scope,
        "downstream": {
            "command": policy.downstream_command,
            "env_keys": sorted(list(policy.downstream_env.keys())),
        },
        "decoys": [d["name"] for d in policy.decoys],
        "canaries": len(policy.canaries),
        "egress": {
            "allowed_domains": policy.allowed_domains,
            "allowed_email_domains": policy.allowed_email_domains,
        },
        "tools": policy.tool_overrides,
    }
    return redact_credentials(summary, passthrough_credentials(policy.downstream_env))


def mask_secrets(text: str, policy: Policy | None) -> str:
    """Mask canary tokens and downstream environment variable values in text."""
    secrets = set(passthrough_credentials(policy.downstream_env if policy else {}) | checkpoint_credentials())
    if policy:
        for token in policy.canaries:
            if token and len(token) >= 4:
                secrets.add(token)
    import config

    if hasattr(config, "CANARY_TOKENS"):
        for token in config.CANARY_TOKENS:
            if token and len(token) >= 4:
                secrets.add(token)
    return redact_diagnostics(text, secrets)


def format_masked_traceback(exc: BaseException, policy: Policy | None) -> str:
    """Format full exception traceback including sub-exceptions, with secrets masked."""
    tb_lines = traceback.format_exception(exc)
    return mask_secrets("".join(tb_lines), policy)


def unwrap_exceptions(exc: BaseException) -> list[BaseException]:
    """Recursively unwrap an ExceptionGroup / BaseExceptionGroup into leaf exceptions."""
    try:
        group_type: type[BaseException] | tuple[type[BaseException], ...] = BaseExceptionGroup
    except NameError:
        group_type = ()

    if isinstance(exc, group_type):
        leafs: list[BaseException] = []
        for sub in getattr(exc, "exceptions", []):
            leafs.extend(unwrap_exceptions(sub))
        return leafs
    return [exc]


def _run_verify_audit(argv: list[str]) -> int:
    parser = GatewayArgumentParser(
        prog="tripwire verify-audit",
        description="Verify a TripWire JSONL audit log and its companion hash chain.",
    )
    parser.add_argument("events", type=Path, help="Path to events.jsonl")
    parser.add_argument("--chain", type=Path, help="Optional companion chain path")
    parser.add_argument("--checkpoint-store", type=Path, help="External checkpoint JSONL store")
    parser.add_argument("--public-key", type=Path, help="Trusted Ed25519 public key PEM")
    parser.add_argument("--log-id", help="Select a log from a multi-log checkpoint store")
    parser.add_argument("--require-zero-unanchored", action="store_true", help="Require an anchor at the local head")
    try:
        args = parser.parse_args(argv)
        if (args.checkpoint_store is None) != (args.public_key is None):
            parser.error("--checkpoint-store and --public-key must be supplied together")
        if args.checkpoint_store is None and (args.log_id is not None or args.require_zero_unanchored):
            parser.error("--log-id and --require-zero-unanchored require checkpoint verification")
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    if args.checkpoint_store is None:
        from tripwire.audit_chain import verify_audit_chain

        ok, summary = verify_audit_chain(args.events, args.chain)
    else:
        from tripwire.checkpoints import verify_audit_chain_with_checkpoints

        ok, summary = verify_audit_chain_with_checkpoints(
            args.events, args.chain, args.checkpoint_store, args.public_key,
            log_id=args.log_id, require_zero_unanchored=args.require_zero_unanchored,
        )
    secrets = checkpoint_credentials()
    for field in ("reason", "log_id"):
        if isinstance(summary.get(field), str):
            summary[field] = redact_credentials(summary[field], secrets)
    sys.stdout.write(json.dumps({"ok": ok, **summary}, indent=2, allow_nan=False) + "\n")
    return 0 if ok else 1


def _run_checkpoint_command(command: str, argv: list[str]) -> int:
    from tripwire.checkpoints import (
        DEFAULT_LOG_ID, CheckpointError, CheckpointPublisher, FileCheckpointStore, WebhookCheckpointSink,
        generate_ed25519_keypair, load_private_key,
    )

    parser = GatewayArgumentParser(prog=f"tripwire {command}")
    parser.add_argument("--private-key", required=True, type=Path, help="Ed25519 private key PEM path")
    if command == "checkpoint-keygen":
        parser.add_argument("--public-key", required=True, type=Path, help="Ed25519 public key PEM output path")
        parser.add_argument("--force", action="store_true", help="Replace existing key files")
    else:
        parser.add_argument("events", type=Path, help="Path to events.jsonl")
        parser.add_argument("--store", required=True, type=Path, help="External checkpoint JSONL store")
        parser.add_argument("--log-id", default=DEFAULT_LOG_ID, help="Stable audit log ID (default: %(default)s)")
        parser.add_argument("--webhook", help="Optional HTTPS checkpoint delivery endpoint")
        parser.add_argument("--webhook-token-env", metavar="ENV_VAR", help="Environment variable with the bearer token")
        parser.add_argument("--allow-insecure-localhost", action="store_true", help="Allow loopback HTTP for testing")
    try:
        args = parser.parse_args(argv)
        if command == "checkpoint-keygen":
            summary = {"key_id": generate_ed25519_keypair(args.private_key, args.public_key, force=args.force)}
        else:
            if not args.webhook and (args.webhook_token_env or args.allow_insecure_localhost):
                parser.error("webhook options require --webhook")
            webhook = None
            if args.webhook:
                token = os.getenv(args.webhook_token_env) if args.webhook_token_env else None
                if args.webhook_token_env and not token:
                    raise CheckpointError("checkpoint webhook token environment variable is empty or missing")
                webhook = WebhookCheckpointSink(
                    args.webhook, bearer_token=token, allow_insecure_localhost=args.allow_insecure_localhost,
                )
            publisher = CheckpointPublisher(
                FileCheckpointStore(args.store), load_private_key(args.private_key),
                log_id=args.log_id,
            )
            checkpoint = publisher.publish(args.events)
            if webhook is not None:
                webhook.append(checkpoint)
            summary = {"key_id": checkpoint["key_id"], "anchored_seq": checkpoint["seq"]}
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    except CheckpointError as exc:
        secrets = checkpoint_credentials(getattr(args, "webhook_token_env", None))
        sys.stderr.write(redact_diagnostics(f"Checkpoint error: {exc}\n", secrets))
        return 1

    sys.stdout.write(json.dumps(summary, indent=2, allow_nan=False) + "\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entry point for the TripWire gateway.

    Exit codes:
      0: Succeeded (check mode or clean shutdown).
      2: Usage or configuration error.
      3: Downstream process failed to start.
    """
    argv_items = list(argv) if argv is not None else sys.argv[1:]
    if argv_items and argv_items[0] == "audit-tools":
        from tripwire.trifecta_audit import build_audit_tools_parser, run_trifecta_audit_cli

        try:
            audit_args = build_audit_tools_parser().parse_args(argv_items[1:])
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else 2
        return run_trifecta_audit_cli(audit_args.manifest, output_json=audit_args.output_json)

    if argv_items and argv_items[0] == "verify-audit":
        return _run_verify_audit(argv_items[1:])

    if argv_items and argv_items[0] in {"checkpoint-keygen", "checkpoint-create"}:
        return _run_checkpoint_command(argv_items[0], argv_items[1:])

    try:
        args = parse_args(argv_items)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    debug_enabled = bool(args.debug or os.environ.get("TRIPWIRE_DEBUG") == "1")

    try:
        policy = build_policy_from_cli(args)
    except PolicyError as exc:
        sys.stderr.write(mask_secrets(f"Policy error: {exc}\n", None))
        return 2
    except Exception as exc:
        if debug_enabled:
            sys.stderr.write(format_masked_traceback(exc, None))
            sys.stderr.flush()
        else:
            sys.stderr.write(mask_secrets(f"Unexpected configuration error: {exc}\n", None))
        return 2

    if args.check:
        summary = format_check_summary(policy)
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        sys.stdout.flush()
        return 0

    # Gateway server mode: resolve downstream command explicitly before launching
    try:
        from proxy import resolve_downstream_command, run_gateway

        policy.downstream_command = resolve_downstream_command(policy.downstream_command)
    except Exception as exc:
        if debug_enabled:
            sys.stderr.write(format_masked_traceback(exc, policy))
            sys.stderr.flush()
        else:
            sys.stderr.write(mask_secrets(f"Downstream process failed to start: {exc}\n", policy))
            sys.stderr.flush()
        return 3

    try:
        import anyio

        anyio.run(run_gateway, policy)
        return 0
    except BaseException as exc:
        leafs = unwrap_exceptions(exc)
        if debug_enabled:
            sys.stderr.write(format_masked_traceback(exc, policy))
            sys.stderr.flush()

        timeout_err = next((e for e in leafs if isinstance(e, TimeoutError)), None)
        if timeout_err is not None:
            if not debug_enabled:
                sys.stderr.write("Downstream startup timed out\n")
                sys.stderr.flush()
            return 3

        val_err = next((e for e in leafs if isinstance(e, ValueError)), None)
        if val_err is not None:
            if not debug_enabled:
                sys.stderr.write(mask_secrets(f"Configuration error during startup: {val_err}\n", policy))
                sys.stderr.flush()
            return 2

        ds_err = next(
            (e for e in leafs if isinstance(e, (FileNotFoundError, ConnectionRefusedError, ProcessLookupError))),
            None,
        )
        if ds_err is not None:
            if not debug_enabled:
                sys.stderr.write(mask_secrets(f"Downstream process failed to start: {ds_err}\n", policy))
                sys.stderr.flush()
            return 3

        if not debug_enabled:
            sys.stderr.write(mask_secrets(f"Gateway error: {exc}\n", policy))
            sys.stderr.flush()
        return 3
