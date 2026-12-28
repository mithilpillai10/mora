"""Command-line interface for the TripWire MCP Gateway."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import errno
import json
import os
from pathlib import Path
import re
import sys
import traceback
from typing import Any

import config
from tripwire.behavior_policy import (
    BP002_DIGEST_MISMATCH, DEFAULT_SERVER_ID, BehaviorPolicyError, load_behavior_policy_snapshot,
    validate_behavior_policy,
)
from tripwire.downstream_env import (
    checkpoint_credentials, passthrough_credentials, redact_credentials, redact_diagnostics,
)
from tripwire.engine import policy_from_config
from tripwire.policy import (
    BehaviorPolicyActivation, Policy, PolicyError, SkillsPolicy, load_policy, load_skills_policy,
    read_bounded_regular_file,
)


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
        epilog=(
            "Subcommands: ui, proxy-http, audit-tools, validate-policy, audit-skills, verify-audit, "
            "checkpoint-keygen, checkpoint-create, delegate-keygen, "
            "delegate-mint, delegate-attenuate, delegate-verify."
        ),
    )
    parser.add_argument(
        "--policy",
        type=str,
        default=None,
        help="Path to the TOML policy file.",
    )
    parser.add_argument("--aggregator", metavar="FILE", help="Serve one stdio endpoint for the upstreams in this TOML file.")
    parser.add_argument(
        "--dedicated-workflow", action="store_true",
        help="Assert that the trusted host dedicates this subprocess and its private pipes to one authorized workflow.",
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
    _add_behavior_policy_flags(parser)
    _add_delegation_proxy_flags(parser)
    parser.add_argument(
        "downstream",
        nargs="*",
        default=[],
        help="Optional downstream command override following '--'.",
    )
    return parser


def _add_behavior_policy_flags(parser: GatewayArgumentParser, *, required: bool = False) -> None:
    parser.add_argument("--behavior-policy", metavar="FILE", type=Path, required=required)
    parser.add_argument("--behavior-policy-sha256", metavar="HEX", help="Pin the reviewed artifact digest.")
    parser.add_argument("--server-id", help="Select the single-server policy scope (default: default).")


def _behavior_error_report(exc: BehaviorPolicyError) -> dict[str, Any]:
    stale_review = bool(exc.diagnostics) and all(
        item.code == BP002_DIGEST_MISMATCH and item.path == "$.review.acknowledged_policy_digest"
        for item in exc.diagnostics
    )
    return {
        "structurally_valid": stale_review,
        "valid": False,
        "activatable": False,
        "state": "reviewed" if stale_review else None,
        "policy_digest": None,
        "artifact_digest": None,
        "diagnostics": [item.to_dict() for item in exc.diagnostics],
        "truncated": exc.truncated,
        "pending_checks": [],
    }


def _print_behavior_error(exc: BehaviorPolicyError) -> None:
    sys.stderr.write(f"{exc}\n")
    for item in exc.diagnostics:
        sys.stderr.write(f"{item.code} {item.path} {item.message}\n")
    if exc.truncated:
        sys.stderr.write("Additional diagnostics were omitted.\n")


def _report_behavior_startup_error(args: argparse.Namespace, exc: BehaviorPolicyError) -> int:
    if args.check:
        print(json.dumps({"behavior_policy": _behavior_error_report(exc)}, indent=2))
    else:
        _print_behavior_error(exc)
    return 2


def _resolve_behavior_policy(
    args: argparse.Namespace,
    policy: Policy | None,
    *,
    server_ids: tuple[str, ...] | None = None,
    single_server_id: str | None = None,
    lint: bool = False,
) -> tuple[BehaviorPolicyActivation | None, dict[str, Any] | None]:
    if args.behavior_policy is None:
        if args.behavior_policy_sha256 is not None or args.server_id is not None:
            raise PolicyError("--behavior-policy-sha256 and --server-id require --behavior-policy")
        return None, None
    if server_ids is not None and args.server_id is not None:
        raise PolicyError("--server-id applies only to single-server mode")

    artifact, _ = load_behavior_policy_snapshot(args.behavior_policy)
    scope = args.server_id if args.server_id is not None else single_server_id
    if lint:
        activation = None
        result = validate_behavior_policy(
            artifact, operational_policy=policy, expected_server_ids=server_ids, single_server_id=scope,
            expected_artifact_sha256=args.behavior_policy_sha256,
        )
    else:
        assert policy is not None
        activation, result = BehaviorPolicyActivation.bind(
            artifact, policy, expected_server_ids=server_ids, single_server_id=scope,
            expected_artifact_sha256=args.behavior_policy_sha256,
        )
    return activation, {**result.to_dict(), "structurally_valid": True}


def _run_validate_policy(argv: list[str]) -> int:
    from tripwire.aggregator_config import AggregatorConfigError, load_aggregator_config

    parser = GatewayArgumentParser(prog="mora validate-policy")
    _add_behavior_policy_flags(parser, required=True)
    parser.add_argument("--policy", metavar="FILE")
    parser.add_argument("--aggregator", metavar="FILE")
    parser.add_argument("--json", action="store_true", dest="output_json")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    try:
        aggregate = load_aggregator_config(args.aggregator) if args.aggregator else None
        policy = load_policy(args.policy, aggregate=aggregate is not None) if args.policy else None
        if policy is not None and aggregate is not None:
            _validate_aggregate_policy(policy)
        _, report = _resolve_behavior_policy(
            args, policy, server_ids=aggregate.server_ids if aggregate is not None else None, lint=True,
        )
    except BehaviorPolicyError as exc:
        report = _behavior_error_report(exc)
    except (AggregatorConfigError, PolicyError):
        sys.stderr.write("Could not validate the supplied operational configuration or server scope.\n")
        return 2
    assert report is not None
    if args.output_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Structural validity: {report['structurally_valid']}")
        print(f"Review state: {report['state'] or 'unavailable'}")
        print(f"Activation eligibility for supplied context: {report['activatable']}")
        print(f"Policy digest: {report['policy_digest'] or 'unavailable'}")
        print(f"Artifact digest: {report['artifact_digest'] or 'unavailable'}")
        print(f"Pending checks: {', '.join(report['pending_checks']) or 'none'}")
        for item in report["diagnostics"]:
            print(f"{item['code']} {item['path']} {item['message']}")
        if report["truncated"]:
            print("Additional diagnostics were omitted.")
    return 0 if report["valid"] else 2


def _add_delegation_proxy_flags(parser: GatewayArgumentParser) -> None:
    """Attach shared MCP02 delegation flags to stdio and HTTP proxy parsers."""
    parser.add_argument(
        "--delegation-root-key",
        type=Path,
        default=None,
        help="Ed25519 root public key PEM path for verifying X-Mora-Delegation chains.",
    )
    parser.add_argument(
        "--delegation-audience",
        type=str,
        default=None,
        help="Canonical RFC 8707 audience URI required on delegation chains.",
    )
    parser.add_argument(
        "--require-delegation",
        action="store_true",
        default=False,
        help="Reject requests without a valid MCP02 delegation chain.",
    )
    parser.add_argument(
        "--require-delegation-proof",
        action="store_true",
        default=False,
        help="Require DPoP-style X-Mora-Delegation-Proof holder proof-of-possession.",
    )
    parser.add_argument(
        "--delegation-revocations",
        type=Path,
        default=None,
        help="Optional JSONL revocation store path for cascading jti revocation.",
    )


def _apply_delegation_cli_overrides(policy: Policy, args: argparse.Namespace) -> None:
    """Apply delegation CLI overrides to Policy.delegation and validate if enabled."""
    from tripwire.delegation import DelegationError, canonicalize_audience, load_public_key

    del_cfg = policy.delegation
    if getattr(args, "delegation_root_key", None) is not None:
        p = Path(args.delegation_root_key)
        del_cfg.root_public_key_path = str(policy.policy_dir / p) if (getattr(args, "policy", None) and not p.is_absolute()) else str(p)
        del_cfg.enabled = True
    if getattr(args, "delegation_audience", None) is not None:
        try:
            del_cfg.audience = canonicalize_audience(args.delegation_audience.strip())
        except DelegationError as exc:
            raise PolicyError(f"Invalid --delegation-audience: {exc}") from None
        del_cfg.enabled = True
    if getattr(args, "require_delegation", False):
        del_cfg.required = True
        del_cfg.enabled = True
    if getattr(args, "require_delegation_proof", False):
        del_cfg.require_holder_proof = True
        del_cfg.enabled = True
    if getattr(args, "delegation_revocations", None) is not None:
        p = Path(args.delegation_revocations)
        del_cfg.revocations_path = str(policy.policy_dir / p) if (getattr(args, "policy", None) and not p.is_absolute()) else str(p)

    if del_cfg.enabled:
        if not del_cfg.root_public_key_path:
            raise PolicyError("Delegation enabled without --delegation-root-key or delegation.root_public_key_path")
        try:
            load_public_key(del_cfg.root_public_key_path)
        except DelegationError as exc:
            raise PolicyError(f"Invalid delegation root public key: {exc}") from None
        if not del_cfg.audience:
            raise PolicyError("Delegation enabled without --delegation-audience or delegation.audience")
        try:
            del_cfg.audience = canonicalize_audience(del_cfg.audience)
        except DelegationError as exc:
            raise PolicyError(f"Invalid delegation audience: {exc}") from None


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse and validate command-line arguments."""
    parser = get_parser()
    return parser.parse_args(list(argv) if argv is not None else None)


def build_policy_from_cli(
    args: argparse.Namespace, *, default_policy: Policy | None = None, aggregate: bool = False,
) -> Policy:
    """Load policy from file and apply CLI argument overrides."""
    if args.policy:
        policy = load_policy(args.policy, aggregate=aggregate)
    elif default_policy is not None:
        policy = default_policy
    else:
        raise PolicyError("Policy file is required (--policy)")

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
    _apply_delegation_cli_overrides(policy, args)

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
        "delegation": {
            "enabled": policy.delegation.enabled,
            "required": policy.delegation.required,
            "require_holder_proof": policy.delegation.require_holder_proof,
            "audience": policy.delegation.audience,
            "max_depth": policy.delegation.max_depth,
        },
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


def _split_csv_flags(values: Sequence[str] | None) -> list[str] | None:
    if not values:
        return None
    items: list[str] = []
    for entry in values:
        for part in entry.split(","):
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return items


def _read_chain_input(raw_or_path: str) -> str:
    from tripwire.audit_chain import _strict_json_loads
    from tripwire.delegation import MAX_CHAIN_BYTES, DelegationError

    candidate = raw_or_path.strip()
    # A base64url envelope plus the JSON wrapper emitted by the CLI fits this cap.
    limit = MAX_CHAIN_BYTES * 2
    if len(candidate) > limit:
        raise DelegationError("delegation chain input exceeds the byte limit")
    raw = candidate.encode("utf-8", errors="surrogatepass")
    if candidate and not candidate.startswith("{") and len(candidate) <= 4096:
        try:
            raw = read_bounded_regular_file(Path(candidate), limit)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as exc:
            # Windows can report an invalid filename when a base64url
            # envelope exceeds the maximum length of a path component.
            name_too_long = exc.errno == errno.ENAMETOOLONG or (
                len(candidate) > 255 and getattr(exc, "winerror", None) in (123, 206)
            )
            if not name_too_long or not re.fullmatch(r"[A-Za-z0-9_-]+", candidate):
                raise DelegationError("cannot read delegation chain file") from exc
    if len(raw) > limit:
        raise DelegationError("delegation chain input exceeds the byte limit")
    try:
        text = raw.decode("utf-8").strip()
        if text.startswith("{"):
            parsed = _strict_json_loads(text.encode("utf-8"))
            if isinstance(parsed, dict) and isinstance(parsed.get("chain"), str):
                return parsed["chain"]
            raise ValueError("chain wrapper must contain a string")
        return text
    except ValueError as exc:
        raise DelegationError("invalid delegation chain input") from exc


def _run_delegation_command(command: str, argv: list[str]) -> int:
    from tripwire.delegation import (
        MAX_DELEGATION_DEPTH,
        DelegationError,
        RevocationStore,
        attenuate_token,
        ed25519_key_id,
        encode_chain,
        generate_ed25519_keypair,
        load_private_key,
        load_public_key,
        mint_root_token,
        public_key_to_cnf,
        verify_delegation_chain,
    )

    parser = GatewayArgumentParser(prog=f"tripwire {command}")
    if command == "delegate-keygen":
        parser.add_argument("--private-key", required=True, type=Path, help="Ed25519 private key PEM output path")
        parser.add_argument("--public-key", required=True, type=Path, help="Ed25519 public key PEM output path")
        parser.add_argument("--force", action="store_true", help="Replace existing key files")
    elif command == "delegate-mint":
        parser.add_argument("--sub", required=True, type=str, help="Accountable subject principal ID")
        parser.add_argument("--client-id", required=True, type=str, help="Root acting agent client_id")
        parser.add_argument("--iss", default="mora-root", type=str, help="Root issuer ID (default: %(default)s)")
        parser.add_argument("--aud", required=True, type=str, help="Canonical RFC 8707 audience URI")
        parser.add_argument("--tools", required=True, action="append", help="Allowed tools (comma-separated or repeatable)")
        parser.add_argument("--ttl", type=float, default=300.0, help="Token TTL in seconds (default: %(default)s)")
        parser.add_argument("--domains", action="append", default=None, help="Optional allowed domains")
        parser.add_argument("--path-prefixes", action="append", default=None, help="Optional allowed path prefixes")
        parser.add_argument("--max-calls", type=int, default=None, help="Optional max_calls budget")
        parser.add_argument("--holder-public-key", required=True, type=Path, help="Holder Ed25519 public key PEM")
        parser.add_argument("--signing-key", required=True, type=Path, help="Root Ed25519 private key PEM")
        parser.add_argument("--jti", default=None, type=str, help="Optional explicit jti")
        parser.add_argument("--taint-ingress", action="store_true", help="Set ingress_tainted=true")
        parser.add_argument("--taint-sensitive", action="store_true", help="Set sensitive_read_seen=true")
        parser.add_argument("--raw", action="store_true", help="Output only the compact base64url chain string")
    elif command == "delegate-attenuate":
        parser.add_argument("--chain", required=True, type=str, help="Parent delegation chain envelope or file path")
        parser.add_argument("--signing-key", required=True, type=Path, help="Delegator Ed25519 private key PEM")
        parser.add_argument("--holder-public-key", required=True, type=Path, help="Child holder Ed25519 public key PEM")
        parser.add_argument("--client-id", required=True, type=str, help="Child acting agent client_id")
        parser.add_argument("--aud", default=None, type=str, help="Optional narrower RFC 8707 audience URI")
        parser.add_argument("--tools", action="append", default=None, help="Narrower allowed tools")
        parser.add_argument("--ttl", type=float, default=None, help="Optional narrower TTL in seconds")
        parser.add_argument("--domains", action="append", default=None, help="Optional narrower allowed domains")
        parser.add_argument("--path-prefixes", action="append", default=None, help="Optional narrower path prefixes")
        parser.add_argument("--max-calls", type=int, default=None, help="Optional narrower max_calls budget")
        parser.add_argument("--jti", default=None, type=str, help="Optional explicit jti")
        parser.add_argument("--taint-ingress", action="store_true", help="Latch ingress_tainted=true")
        parser.add_argument("--taint-sensitive", action="store_true", help="Latch sensitive_read_seen=true")
        parser.add_argument("--raw", action="store_true", help="Output only the compact base64url chain string")
    elif command == "delegate-verify":
        parser.add_argument("chain_pos", nargs="?", default=None, help="Delegation chain envelope or file path")
        parser.add_argument("--chain", dest="chain_flag", default=None, help="Delegation chain envelope or file path")
        parser.add_argument("--root-public-key", required=True, type=Path, help="Trusted root Ed25519 public key PEM")
        parser.add_argument("--aud", required=True, type=str, help="Expected canonical RFC 8707 audience URI")
        parser.add_argument("--revocations", default=None, type=Path, help="Optional JSONL revocation registry")
        parser.add_argument("--max-depth", type=int, default=MAX_DELEGATION_DEPTH, help="Maximum delegation depth")

    try:
        args = parser.parse_args(argv)
        if command == "delegate-keygen":
            _, pub = generate_ed25519_keypair(args.private_key, args.public_key, force=args.force)
            summary: dict[str, Any] = {"key_id": ed25519_key_id(pub), "cnf": public_key_to_cnf(pub)}
        elif command == "delegate-mint":
            tools = _split_csv_flags(args.tools) or []
            signing_key = load_private_key(args.signing_key)
            holder_pub = load_public_key(args.holder_public_key)
            dt0 = mint_root_token(
                signing_key=signing_key,
                sub=args.sub,
                iss=args.iss,
                client_id=args.client_id,
                aud=args.aud,
                holder_public_key=holder_pub,
                allowed_tools=tools,
                ttl_s=args.ttl,
                jti=args.jti,
                allowed_domains=_split_csv_flags(args.domains),
                allowed_path_prefixes=_split_csv_flags(args.path_prefixes),
                max_calls=args.max_calls,
                ingress_tainted=args.taint_ingress,
                sensitive_read_seen=args.taint_sensitive,
            )
            encoded = encode_chain([dt0])
            if args.raw:
                sys.stdout.write(encoded + "\n")
                return 0
            summary = {
                "chain": encoded,
                "sub": dt0["sub"],
                "client_id": dt0["client_id"],
                "root_jti": dt0["jti"],
                "leaf_jti": dt0["jti"],
                "exp": dt0["exp"],
                "depth": 1,
            }
        elif command == "delegate-attenuate":
            parent_env = _read_chain_input(args.chain)
            signing_key = load_private_key(args.signing_key)
            holder_pub = load_public_key(args.holder_public_key)
            chain = attenuate_token(
                parent_env,
                delegator_signing_key=signing_key,
                client_id=args.client_id,
                holder_public_key=holder_pub,
                allowed_tools=_split_csv_flags(args.tools),
                aud=args.aud,
                ttl_s=args.ttl,
                jti=args.jti,
                allowed_domains=_split_csv_flags(args.domains),
                allowed_path_prefixes=_split_csv_flags(args.path_prefixes),
                max_calls=args.max_calls,
                ingress_tainted=args.taint_ingress,
                sensitive_read_seen=args.taint_sensitive,
            )
            encoded = encode_chain(chain)
            if args.raw:
                sys.stdout.write(encoded + "\n")
                return 0
            summary = {
                "chain": encoded,
                "sub": chain[-1]["sub"],
                "client_id": chain[-1]["client_id"],
                "root_jti": chain[0]["jti"],
                "leaf_jti": chain[-1]["jti"],
                "exp": chain[-1]["exp"],
                "depth": len(chain),
            }
        else:
            raw_chain = args.chain_flag if args.chain_flag is not None else args.chain_pos
            if not raw_chain:
                parser.error("delegation chain is required (positional or --chain)")
            chain_env = _read_chain_input(raw_chain)
            root_pub = load_public_key(args.root_public_key)
            rev_store = RevocationStore(args.revocations) if args.revocations is not None else None
            verified = verify_delegation_chain(
                chain_env,
                root_public_key=root_pub,
                audience=args.aud,
                revocation_store=rev_store,
                max_depth=args.max_depth,
            )
            summary = {
                "ok": True,
                "sub": verified.sub,
                "acting_agent": verified.acting_agent,
                "chain": list(verified.chain),
                "depth": verified.depth,
                "root_jti": verified.root_jti,
                "leaf_jti": verified.leaf_jti,
                "allowed_tools": sorted(verified.allowed_tools),
                "expires_at": verified.expires_at,
                "taint": {
                    "ingress_tainted": verified.taint.ingress_tainted,
                    "sensitive_read_seen": verified.taint.sensitive_read_seen,
                },
            }
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    except DelegationError as exc:
        secrets = checkpoint_credentials()
        if command == "delegate-verify":
            sys.stdout.write(json.dumps({"ok": False, "error": redact_credentials(str(exc), secrets)}, indent=2) + "\n")
            return 1
        sys.stderr.write(redact_diagnostics(f"Delegation error: {exc}\n", secrets))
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
    _add_behavior_policy_flags(parser)
    _add_delegation_proxy_flags(parser)
    return parser


def _validate_http_checkpoint_config(args: argparse.Namespace, events_path: Path) -> tuple[Any, int, Any] | None:
    """Resolve and validate checkpoint settings without writing files or starting delivery."""
    from tripwire.audit_chain import companion_chain_path
    from tripwire.checkpoints import (
        DEFAULT_LOG_ID,
        CheckpointPublisher,
        FileCheckpointStore,
        WebhookCheckpointSink,
        _same_file,
        load_private_key,
    )

    store_path = args.checkpoint_store or os.getenv(config.CHECKPOINT_STORE_PATH_ENV)
    webhook_url = args.checkpoint_webhook or os.getenv(config.CHECKPOINT_WEBHOOK_URL_ENV)
    interval_env = os.getenv(config.CHECKPOINT_INTERVAL_EVENTS_ENV)
    private_path = args.checkpoint_private_key or (
        Path(p) if (p := os.getenv(config.CHECKPOINT_PRIVATE_KEY_PATH_ENV)) else None
    )
    if not store_path:
        if webhook_url:
            raise ValueError("checkpoint webhook requires a checkpoint store path")
        if (
            private_path is not None or os.getenv(config.CHECKPOINT_PRIVATE_KEY_PEM_ENV)
            or args.checkpoint_interval is not None or interval_env is not None
        ):
            raise ValueError("checkpoint signing key and interval options require a checkpoint store path")
        return None

    try:
        interval = args.checkpoint_interval if args.checkpoint_interval is not None else int(
            interval_env if interval_env is not None else "100"
        )
    except ValueError:
        raise ValueError("checkpoint interval must be a positive integer") from None
    if type(interval) is not int or interval < 1:
        raise ValueError("checkpoint interval must be a positive integer")

    store = FileCheckpointStore(Path(store_path))
    if any(_same_file(store.path, path) for path in (events_path, companion_chain_path(events_path))):
        raise ValueError("checkpoint store must be separate from the local audit files")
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
    if not log_id.strip():
        raise ValueError("checkpoint log ID must be a nonempty string")
    log_id.encode("utf-8")
    return CheckpointPublisher(store, key, log_id=log_id, webhook=webhook), interval, webhook


def _resolve_http_audit_writer(events_path: Path, *, audit_chain: bool, checkpoints: tuple[Any, int, Any] | None) -> Any:
    from tripwire.audit_chain import AuditChainWriter

    if checkpoints is None:
        return AuditChainWriter(events_path) if audit_chain else None
    publisher, interval, webhook = checkpoints
    return AuditChainWriter(
        events_path,
        checkpoint_callback=publisher.publish,
        checkpoint_interval_events=interval,
        checkpoint_close=webhook.close if webhook is not None else None,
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
    _apply_delegation_cli_overrides(policy, args)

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
    secrets = checkpoint_credentials(args.checkpoint_webhook_token_env)
    policy: Policy | None = None

    try:
        cfg, proxy_secrets = build_http_proxy_config_from_cli(args)
        secrets |= proxy_secrets
        policy = cfg.policy
        cfg.behavior_activation, behavior_report = _resolve_behavior_policy(
            args, policy, single_server_id=DEFAULT_SERVER_ID, lint=args.check,
        )
        assert cfg.events_path is not None
        checkpoints = _validate_http_checkpoint_config(args, cfg.events_path)
        if not args.check:
            cfg.audit_writer = _resolve_http_audit_writer(
                cfg.events_path, audit_chain=cfg.audit_chain, checkpoints=checkpoints
            )
    except BehaviorPolicyError as exc:
        return _report_behavior_startup_error(args, exc)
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
            "delegation": {
                "enabled": cfg.policy.delegation.enabled,
                "required": cfg.policy.delegation.required,
                "require_holder_proof": cfg.policy.delegation.require_holder_proof,
                "audience": cfg.policy.delegation.audience,
                "max_depth": cfg.policy.delegation.max_depth,
            },
        }
        if behavior_report is not None:
            summary["behavior_policy"] = behavior_report
        sys.stdout.write(json.dumps(redact_credentials(summary, secrets), indent=2) + "\n")
        sys.stdout.flush()
        return 0 if behavior_report is None or behavior_report["valid"] else 2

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


def _run_audit_skills(argv: Sequence[str]) -> int:
    from tripwire.audit_chain import _MAX_JSONL_RECORD_BYTES, _strict_json_loads
    from tripwire.skills_integrity import audit_skill_directory, audit_skill_manifest

    parser = GatewayArgumentParser(prog="mora audit-skills", description="Audit MCP skills offline.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--manifest", type=Path, help="Saved skills/list result or JSON array of skill descriptors.")
    source.add_argument("--skill-dir", type=Path, help="Directory containing SKILL.md and declared companion files.")
    parser.add_argument("--policy", type=Path, help="Optional TOML policy with skills settings.")
    parser.add_argument("--json", action="store_true", help="Print a machine-readable report.")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code

    skills = []
    errors = []
    try:
        policy_path = args.policy or os.getenv("TRIPWIRE_POLICY_PATH")
        policy = load_skills_policy(policy_path) if policy_path else SkillsPolicy()
        if args.manifest is not None:
            payload = _strict_json_loads(read_bounded_regular_file(args.manifest, _MAX_JSONL_RECORD_BYTES))
            skills = audit_skill_manifest(payload, policy)
        else:
            skills = audit_skill_directory(args.skill_dir, policy)
    except (OSError, ValueError, PolicyError) as exc:
        errors.append(str(exc))

    quarantined = sum(bool(skill["reason"]) for skill in skills)
    credentials = checkpoint_credentials()
    if args.json:
        report = {
            "total_skills": len(skills),
            "passed": len(skills) - quarantined,
            "quarantined": quarantined,
            "skills": skills,
            "errors": errors,
        }
        print(json.dumps(redact_credentials(report, credentials), indent=2))
    else:
        print(f"Skills: {len(skills)} total, {len(skills) - quarantined} passed, {quarantined} quarantined")
        for error in errors:
            print(f"  Error: {ascii(redact_diagnostics(error, credentials))}")
        for skill in skills:
            if skill["reason"]:
                reason = ascii(redact_diagnostics(skill["reason"], credentials))
                print(f"  {skill['name']}: {reason}")
                for finding in skill["findings"]:
                    print(f"    {ascii(redact_diagnostics(finding, credentials))}")
    return 1 if quarantined or errors else 0


def _run_ui(argv: list[str]) -> int:
    parser = GatewayArgumentParser(
        prog="tripwire ui",
        description="Serve the local Mora Workbench on http://127.0.0.1:8000/.",
    )
    parser.add_argument(
        "--app",
        action="store_true",
        default=False,
        help="Open the Workbench in a desktop-style browser app window after startup.",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2

    from tripwire.ui_launcher import run_ui

    return run_ui(open_app=bool(args.app))


def _validate_aggregate_policy(policy: Policy) -> None:
    if policy.downstream_env or policy.downstream_cwd is not None:
        raise PolicyError("Aggregate mode does not accept single-server downstream env or cwd policy settings")
    if policy.delegation.enabled or policy.delegation.required or policy.delegation.require_holder_proof:
        raise PolicyError("Aggregate stdio has no trusted client delegation identity provider")


def _run_aggregate_stdio(args: argparse.Namespace) -> int:
    from tripwire.aggregator_config import AggregatorConfigError, load_aggregator_config

    try:
        if args.downstream:
            raise PolicyError("Aggregate mode takes its upstreams only from --aggregator")
        if not args.dedicated_workflow and not args.check:
            raise PolicyError("Aggregate stdio requires a trusted host to launch with --dedicated-workflow")
        aggregate = load_aggregator_config(args.aggregator)
        default_policy = None if args.policy else policy_from_config()
        if default_policy is not None:
            default_policy.policy_dir = Path.cwd()
        policy = build_policy_from_cli(args, default_policy=default_policy, aggregate=True)
        _validate_aggregate_policy(policy)
        activation, behavior_report = _resolve_behavior_policy(
            args, policy, server_ids=aggregate.server_ids, lint=args.check,
        )
    except BehaviorPolicyError as exc:
        return _report_behavior_startup_error(args, exc)
    except (AggregatorConfigError, PolicyError) as exc:
        sys.stderr.write(mask_secrets(f"Aggregate configuration error: {exc}\n", None))
        return 2
    except Exception:
        sys.stderr.write("Aggregate configuration could not be loaded\n")
        return 2

    if args.check:
        summary = {"transport": "stdio", "servers": aggregate.server_ids, "ownership": "dedicated-workflow"}
        if behavior_report is not None:
            summary["behavior_policy"] = behavior_report
        print(json.dumps(summary))
        return 0 if behavior_report is None or behavior_report["valid"] else 2

    try:
        import anyio
        from proxy import _gateway_audit_writer, _resolve_audit_chain_enabled
        from tripwire.aggregator_client import run_aggregate_client

        events_path = Path(policy.events_path or config.EVENTS_LOG_PATH)
        writer = _gateway_audit_writer(events_path, audit_chain=_resolve_audit_chain_enabled(policy))
        try:
            if activation is None:
                anyio.run(run_aggregate_client, aggregate, policy, writer)
            else:
                anyio.run(run_aggregate_client, aggregate, policy, writer, activation)
        finally:
            if writer is not None:
                writer.close()
    except KeyboardInterrupt:
        return 0
    except Exception:
        # Upstream errors, SDK exception text and credentials stay off both pipes.
        sys.stderr.write("Aggregate stdio gateway stopped after a transport or setup error\n")
        return 3
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Main CLI entry point for the TripWire gateway.

    Exit codes:
      0: Succeeded (check mode or clean shutdown).
      1: Skills audit failed.
      2: Usage or configuration error.
      3: Downstream process failed to start.
    """
    argv_items = list(argv) if argv is not None else sys.argv[1:]
    if argv_items and argv_items[0] == "ui":
        return _run_ui(argv_items[1:])
    if argv_items and argv_items[0] == "proxy-http":
        return _run_proxy_http(argv_items[1:])
    if argv_items and argv_items[0] == "validate-policy":
        return _run_validate_policy(argv_items[1:])
    if argv_items and argv_items[0] == "audit-tools":
        from tripwire.trifecta_audit import build_audit_tools_parser, run_trifecta_audit_cli

        try:
            audit_args = build_audit_tools_parser().parse_args(argv_items[1:])
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else 2
        return run_trifecta_audit_cli(
            audit_args.manifest, output_json=audit_args.output_json,
            emit_candidate=audit_args.emit_candidate, server_id=audit_args.server_id,
        )

    if argv_items and argv_items[0] == "audit-skills":
        return _run_audit_skills(argv_items[1:])

    if argv_items and argv_items[0] == "verify-audit":
        return _run_verify_audit(argv_items[1:])

    if argv_items and argv_items[0] in {"checkpoint-keygen", "checkpoint-create"}:
        return _run_checkpoint_command(argv_items[0], argv_items[1:])

    if argv_items and argv_items[0] in {
        "delegate-keygen",
        "delegate-mint",
        "delegate-attenuate",
        "delegate-verify",
    }:
        return _run_delegation_command(argv_items[0], argv_items[1:])

    try:
        args = parse_args(argv_items)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return code

    if args.aggregator is not None:
        return _run_aggregate_stdio(args)
    if args.dedicated_workflow:
        sys.stderr.write("--dedicated-workflow requires --aggregator\n")
        return 2

    debug_enabled = bool(args.debug or os.environ.get("TRIPWIRE_DEBUG") == "1")

    try:
        default_policy = policy_from_config() if args.behavior_policy is not None and not args.policy else None
        policy = build_policy_from_cli(args, default_policy=default_policy)
        activation, behavior_report = _resolve_behavior_policy(
            args, policy, single_server_id=DEFAULT_SERVER_ID, lint=args.check,
        )
    except BehaviorPolicyError as exc:
        return _report_behavior_startup_error(args, exc)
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
        if behavior_report is not None:
            summary["behavior_policy"] = behavior_report
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
        sys.stdout.flush()
        return 0 if behavior_report is None or behavior_report["valid"] else 2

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

        if activation is None:
            anyio.run(run_gateway, policy)
        else:
            anyio.run(run_gateway, policy, activation)
        return 0
    except BaseException as exc:
        leafs = unwrap_exceptions(exc)
        catalog_error = next((e for e in leafs if isinstance(e, BehaviorPolicyError)), None)
        if catalog_error is not None:
            _print_behavior_error(catalog_error)
            return 2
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
