"""Command-line interface for the TripWire MCP Gateway."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import re
import sys
import traceback
from typing import Any

import config
from tripwire.downstream_env import (
    checkpoint_credentials, passthrough_credentials, redact_credentials, redact_diagnostics,
)
from tripwire.engine import policy_from_config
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
        epilog="Subcommands: proxy-http, audit-tools, verify-audit, checkpoint-keygen, checkpoint-create.",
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
        "--audit-chain",
        action="store_true",
        default=None,
        help="Write an audit hash chain alongside the event log.",
    )
    parser.add_argument(
        "--no-audit-chain",
        dest="audit_chain",
        action="store_false",
        help="Disable audit hash chain writing even if enabled in policy.",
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
    if args.audit_chain is not None:
        policy.audit_chain = bool(args.audit_chain)
        setattr(policy, "_cli_audit_chain", bool(args.audit_chain))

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


def build_proxy_http_parser() -> GatewayArgumentParser:
    """Build the argument parser for the ``proxy-http`` subcommand."""
    parser = GatewayArgumentParser(
        prog="tripwire proxy-http",
        description="Run Mora as a Streamable HTTP / SSE MCP reverse proxy.",
    )
    parser.add_argument(
        "--upstream-url",
        required=True,
        type=str,
        help="Upstream MCP Streamable HTTP endpoint URL.",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host interface to bind (default: %(default)s).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8765,
        help="TCP port to bind (default: %(default)s).",
    )
    parser.add_argument(
        "--policy",
        type=str,
        default=None,
        help="Optional path to the TOML policy file.",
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
        "--events-path",
        "--events",
        dest="events_path",
        type=str,
        default=None,
        help="Path to write the event log JSONL file.",
    )
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Additional allowed Origin header (repeatable).",
    )
    parser.add_argument(
        "--upstream-header-env",
        action="append",
        default=[],
        metavar="Header:ENV_VAR",
        help="Forward an upstream HTTP header from an environment variable (repeatable, redacted).",
    )
    parser.add_argument(
        "--auth-token-env",
        type=str,
        default=None,
        metavar="ENV_VAR",
        help="Environment variable containing the Bearer token required by the proxy.",
    )
    parser.add_argument(
        "--allow-insecure-upstream",
        action="store_true",
        default=False,
        help="Allow plaintext http:// upstream URLs on non-loopback hosts.",
    )
    parser.add_argument(
        "--max-sessions",
        type=int,
        default=256,
        help="Maximum concurrent isolated sessions (default: %(default)s).",
    )
    parser.add_argument(
        "--session-ttl",
        type=float,
        default=1800.0,
        help="Idle session TTL in seconds (default: %(default)s).",
    )
    parser.add_argument(
        "--audit-chain",
        action="store_true",
        default=None,
        help="Write an audit hash chain alongside the event log.",
    )
    parser.add_argument(
        "--no-audit-chain",
        dest="audit_chain",
        action="store_false",
        help="Disable audit hash chain writing even if enabled in policy.",
    )
    parser.add_argument(
        "--checkpoint-store",
        type=Path,
        default=None,
        help="Optional external checkpoint JSONL store path.",
    )
    parser.add_argument(
        "--checkpoint-private-key",
        type=Path,
        default=None,
        help="Optional Ed25519 private key PEM path for checkpoints.",
    )
    parser.add_argument(
        "--checkpoint-interval",
        type=int,
        default=None,
        help="Checkpoint publication interval in events.",
    )
    parser.add_argument(
        "--checkpoint-log-id",
        type=str,
        default=None,
        help="Stable audit log ID for checkpoints.",
    )
    parser.add_argument(
        "--checkpoint-webhook",
        type=str,
        default=None,
        help="Optional HTTPS checkpoint delivery endpoint.",
    )
    parser.add_argument(
        "--checkpoint-webhook-token-env",
        type=str,
        default=None,
        metavar="ENV_VAR",
        help="Environment variable containing the checkpoint webhook bearer token.",
    )
    parser.add_argument(
        "--checkpoint-allow-insecure-localhost",
        action="store_true",
        default=False,
        help="Allow loopback HTTP checkpoint webhooks for testing.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        default=False,
        help="Validate configuration without starting the HTTP proxy server.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=False,
        help="Enable debug mode with detailed diagnostics.",
    )
    return parser


def _resolve_http_audit_writer(
    args: argparse.Namespace, events_path: Path, *, audit_chain: bool
) -> Any:
    """Build an AuditChainWriter for HTTP proxy using CLI flags or checkpoint env vars."""
    from tripwire.audit_chain import AuditChainWriter

    store_path = str(args.checkpoint_store) if args.checkpoint_store else os.getenv(config.CHECKPOINT_STORE_PATH_ENV)
    webhook_url = args.checkpoint_webhook or os.getenv(config.CHECKPOINT_WEBHOOK_URL_ENV)
    if not store_path:
        if webhook_url:
            raise ValueError("checkpoint webhook requires a checkpoint store path")
        return AuditChainWriter(events_path) if audit_chain else None

    from tripwire.checkpoints import (
        DEFAULT_LOG_ID,
        CheckpointPublisher,
        FileCheckpointStore,
        WebhookCheckpointSink,
        load_private_key,
    )

    if args.checkpoint_interval is not None:
        interval = args.checkpoint_interval
        if type(interval) is not int or interval < 1:
            raise ValueError("checkpoint interval must be a positive integer")
    else:
        try:
            interval = int(os.getenv(config.CHECKPOINT_INTERVAL_EVENTS_ENV, "100"))
        except ValueError:
            raise ValueError("checkpoint interval must be a positive integer") from None

    private_path = args.checkpoint_private_key or (
        Path(p) if (p := os.getenv(config.CHECKPOINT_PRIVATE_KEY_PATH_ENV)) else None
    )
    key = load_private_key(private_path)

    webhook = None
    if webhook_url:
        token_name = args.checkpoint_webhook_token_env or os.getenv(config.CHECKPOINT_WEBHOOK_TOKEN_NAME_ENV)
        token = os.getenv(token_name or config.CHECKPOINT_WEBHOOK_TOKEN_ENV)
        if token_name and not token:
            raise ValueError("checkpoint webhook token environment variable is empty or missing")
        allow_local = bool(
            args.checkpoint_allow_insecure_localhost
            or os.getenv(config.CHECKPOINT_ALLOW_INSECURE_LOCALHOST_ENV) == "1"
        )
        webhook = WebhookCheckpointSink(
            webhook_url,
            bearer_token=token,
            allow_insecure_localhost=allow_local,
        )

    log_id = args.checkpoint_log_id or os.getenv(config.CHECKPOINT_LOG_ID_ENV, DEFAULT_LOG_ID)
    publisher = CheckpointPublisher(
        FileCheckpointStore(Path(store_path)),
        key,
        log_id=log_id,
        webhook=webhook,
    )

    def close_webhook() -> None:
        if webhook is not None:
            webhook.close()

    return AuditChainWriter(
        events_path,
        checkpoint_callback=publisher.publish,
        checkpoint_interval_events=interval,
        checkpoint_close=close_webhook if webhook is not None else None,
    )


def build_http_proxy_config_from_cli(args: argparse.Namespace) -> tuple[Any, frozenset[str]]:
    """Build and validate an ``HttpProxyConfig`` from parsed ``proxy-http`` CLI arguments."""
    from tripwire.http_proxy import HttpProxyConfig, HttpProxyConfigError

    if not (1 <= int(args.port) <= 65535):
        raise HttpProxyConfigError("port must be between 1 and 65535")

    policy = load_policy(args.policy) if args.policy else policy_from_config()
    if args.mode:
        policy.mode = args.mode
    if args.no_ml:
        policy.ml_scope = "off"
    env_audit_chain = config.get_audit_chain_env()
    if args.audit_chain is False or env_audit_chain is False:
        effective_audit_chain = False
    elif args.audit_chain is True:
        effective_audit_chain = True
    else:
        effective_audit_chain = bool(policy.audit_chain or env_audit_chain is True)
    policy.audit_chain = effective_audit_chain

    if args.events_path:
        ep = Path(args.events_path)
        resolved_events = (policy.policy_dir / ep) if (args.policy and not ep.is_absolute()) else ep
    elif policy.events_path:
        resolved_events = Path(policy.events_path)
    else:
        resolved_events = config.EVENTS_LOG_PATH

    upstream_headers: dict[str, str] = {}
    extra_secrets: set[str] = set()
    for spec in args.upstream_header_env or []:
        if ":" not in spec:
            raise HttpProxyConfigError("--upstream-header-env must use Header:ENV_VAR format")
        header_name, env_var = spec.split(":", 1)
        header_name = header_name.strip()
        env_var = env_var.strip()
        if not header_name or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_var):
            raise HttpProxyConfigError("Invalid --upstream-header-env specification")
        value = os.getenv(env_var)
        if not value:
            raise HttpProxyConfigError(f"Upstream header environment variable '{env_var}' is empty or missing")
        upstream_headers[header_name] = value
        extra_secrets.add(value)

    proxy_token: str | None = None
    if args.auth_token_env:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.auth_token_env):
            raise HttpProxyConfigError("Invalid --auth-token-env variable name")
        tok = os.getenv(args.auth_token_env)
        if not tok or not tok.strip():
            raise HttpProxyConfigError(f"Proxy auth token environment variable '{args.auth_token_env}' is empty or missing")
        proxy_token = tok.strip()
        extra_secrets.add(proxy_token)
    else:
        env_tok = os.getenv("TRIPWIRE_PROXY_TOKEN", "").strip()
        if env_tok:
            proxy_token = env_tok
            extra_secrets.add(proxy_token)

    cfg = HttpProxyConfig(
        upstream_url=args.upstream_url,
        host=args.host,
        port=args.port,
        policy=policy,
        events_path=resolved_events,
        audit_chain=effective_audit_chain,
        allowed_origins=tuple(args.allowed_origin or ()),
        upstream_headers=upstream_headers,
        proxy_token=proxy_token or "",
        allow_insecure_upstream=bool(args.allow_insecure_upstream),
        max_sessions=args.max_sessions,
        session_ttl_s=args.session_ttl,
    )
    all_secrets = cfg.protected_credentials() | frozenset(extra_secrets)
    return cfg, all_secrets


def _run_proxy_http(argv: list[str]) -> int:
    parser = build_proxy_http_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    debug_enabled = bool(args.debug or os.environ.get("TRIPWIRE_DEBUG") == "1")
    secrets: frozenset[str] = checkpoint_credentials()
    policy: Policy | None = None

    try:
        cfg, secrets = build_http_proxy_config_from_cli(args)
        policy = cfg.policy
        if not args.check:
            assert cfg.events_path is not None
            cfg.audit_writer = _resolve_http_audit_writer(
                args, cfg.events_path, audit_chain=cfg.audit_chain
            )
    except (PolicyError, ValueError) as exc:
        msg = redact_diagnostics(mask_secrets(f"Configuration error: {exc}\n", policy), secrets)
        sys.stderr.write(msg)
        return 2
    except Exception as exc:
        if debug_enabled:
            sys.stderr.write(redact_diagnostics(format_masked_traceback(exc, policy), secrets))
        else:
            sys.stderr.write(redact_diagnostics(mask_secrets(f"Configuration error: {exc}\n", policy), secrets))
        return 2

    if args.check:
        summary = {
            "transport": "http-sse",
            "host": cfg.host,
            "port": cfg.port,
            "upstream_url": cfg.upstream_url,
            "allow_insecure_upstream": cfg.allow_insecure_upstream,
            "auth_required": bool(cfg.proxy_token),
            "upstream_header_keys": sorted(cfg.upstream_headers.keys()),
            "allowed_origins": list(cfg.allowed_origins),
            "max_sessions": cfg.max_sessions,
            "session_ttl_s": cfg.session_ttl_s,
            "mode": cfg.policy.mode,
            "ml_scope": cfg.policy.ml_scope,
            "events_path": str(cfg.events_path) if cfg.events_path else None,
            "audit_chain": cfg.audit_chain,
        }
        sys.stdout.write(json.dumps(redact_credentials(summary, secrets), indent=2) + "\n")
        sys.stdout.flush()
        return 0

    from proxy import _redact_gateway_logs
    from tripwire.http_proxy import create_http_proxy_app
    import uvicorn

    app = create_http_proxy_app(cfg)
    try:
        with _redact_gateway_logs(secrets):
            uvicorn.run(
                app,
                host=cfg.host,
                port=cfg.port,
                log_level="info" if debug_enabled else "warning",
            )
        return 0
    except BaseException as exc:
        if debug_enabled:
            sys.stderr.write(redact_diagnostics(format_masked_traceback(exc, policy), secrets))
        else:
            sys.stderr.write(redact_diagnostics(mask_secrets(f"HTTP proxy error: {exc}\n", policy), secrets))
        return 3
    finally:
        if cfg.audit_writer is not None:
            try:
                cfg.audit_writer.close()
            except Exception as exc:
                sys.stderr.write(
                    redact_diagnostics(mask_secrets(f"Audit writer close error: {exc}\n", policy), secrets)
                )


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entry point for the TripWire gateway.

    Exit codes:
      0: Succeeded (check mode or clean shutdown).
      2: Usage or configuration error.
      3: Downstream process failed to start.
    """
    argv_items = list(argv) if argv is not None else sys.argv[1:]
    if argv_items and argv_items[0] == "proxy-http":
        return _run_proxy_http(argv_items[1:])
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
