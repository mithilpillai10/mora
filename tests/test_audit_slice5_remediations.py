"""Regression coverage for offline input validation and packaging hardening."""

from pathlib import Path
import json
import os
import re
import stat

from fastapi.testclient import TestClient
import pytest

from api.main import app
import config
from tripwire import cli, policy, trifecta_audit
from tripwire.checkpoints import generate_ed25519_keypair
from tripwire.delegation import DelegationError, MAX_CHAIN_BYTES, load_private_key


@pytest.mark.parametrize("use_check", [True, False])
@pytest.mark.parametrize("option", [
    ["--checkpoint-private-key", "signer.pem"],
    ["--checkpoint-interval", "1"],
    ["--checkpoint-webhook", "https://example.invalid/checkpoints"],
])
def test_proxy_http_rejects_orphan_checkpoint_options(
    option: list[str], use_check: bool, tmp_path: Path, capsys: pytest.CaptureFixture[str],
) -> None:
    events = tmp_path / "unused.jsonl"
    args = ["proxy-http", "--upstream-url", "http://127.0.0.1:9000/mcp", "--events", str(events), *option]
    if use_check:
        args.append("--check")
    assert cli.main(args) == 2
    assert "require" in capsys.readouterr().err and not events.exists()


def test_proxy_http_checkpoint_check_does_not_create_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events = tmp_path / "events.jsonl"
    store = tmp_path / "external" / "checkpoints.jsonl"
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    generate_ed25519_keypair(private, public)
    monkeypatch.setenv(config.CHECKPOINT_INTERVAL_EVENTS_ENV, "0")
    args = [
        "proxy-http", "--upstream-url", "http://127.0.0.1:9000/mcp",
        "--events", str(events), "--checkpoint-store", str(store),
        "--checkpoint-private-key", str(private), "--check",
    ]
    assert cli.main(args) == 2
    assert cli.main([*args, "--checkpoint-interval", "25"]) == 0
    assert not store.parent.exists() and not events.exists()


def test_proxy_http_check_rejects_orphan_inline_signer(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setenv(config.CHECKPOINT_PRIVATE_KEY_PEM_ENV, "fixture-inline-signer")
    assert cli.main(["proxy-http", "--upstream-url", "http://127.0.0.1:9000/mcp", "--check"]) == 2
    error = capsys.readouterr().err
    assert "require a checkpoint store path" in error
    assert "fixture-inline-signer" not in error


def test_audit_skills_uses_explicit_policy_then_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = tmp_path / "skills.json"
    manifest.write_text(json.dumps([
        {"name": "first", "description": "First skill"},
        {"name": "second", "description": "Second skill"},
    ]), encoding="utf-8")
    restrictive = tmp_path / "restrictive.toml"
    restrictive.write_text("[skills]\nmax_manifest_skills = 1\n", encoding="utf-8")
    permissive = tmp_path / "permissive.toml"
    permissive.write_text("[skills]\nmax_manifest_skills = 2\n", encoding="utf-8")
    args = ["audit-skills", "--manifest", str(manifest), "--json"]
    monkeypatch.setenv("TRIPWIRE_POLICY_PATH", str(restrictive))
    assert cli.main(args) == 1
    assert cli.main([*args, "--policy", str(permissive)]) == 0
    monkeypatch.setenv("TRIPWIRE_POLICY_PATH", str(tmp_path / "missing.toml"))
    assert cli.main(args) == 1


@pytest.mark.parametrize(("kind", "limit"), [
    ("policy", policy._MAX_POLICY_BYTES),
    ("manifest", trifecta_audit.MAX_MANIFEST_BYTES),
    ("chain", MAX_CHAIN_BYTES * 2),
])
def test_local_inputs_read_at_most_limit_plus_one_from_one_open(
    kind: str, limit: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "input"
    with path.open("wb") as stream:
        stream.truncate(limit + 100)
    opens, reads = [], []
    original_open = os.open
    original_fdopen = os.fdopen

    def track_open(target, flags):
        opens.append(target)
        return original_open(target, flags)

    class TrackedStream:
        def __init__(self, fd, mode):
            self.stream = original_fdopen(fd, mode)

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def fileno(self):
            return self.stream.fileno()

        def read(self, length):
            reads.append(length)
            return self.stream.read(length)

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", track_open)
        patch.setattr(os, "fdopen", TrackedStream)
        if kind == "policy":
            with pytest.raises(policy.PolicyError, match="exceeds maximum"):
                policy.load_policy(path)
        elif kind == "manifest":
            assert trifecta_audit.run_trifecta_audit_cli(path) == 2
        else:
            with pytest.raises(DelegationError, match="exceeds the byte limit"):
                cli._read_chain_input(str(path))
    assert opens == [path]
    assert reads == [limit + 1]


def test_local_input_reader_rejects_fifo_and_symlink(tmp_path: Path) -> None:
    paths = [tmp_path]
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo"
        os.mkfifo(fifo)
        regular = tmp_path / "regular"
        regular.write_bytes(b"fixture")
        link = tmp_path / "link"
        link.symlink_to(regular)
        paths.extend((fifo, link))
    for path in paths:
        with pytest.raises(OSError, match="regular file"):
            policy.read_bounded_regular_file(path, 16)


@pytest.mark.parametrize("payload", [
    b'[{}]',
    b'[{"name":"duplicate"},{"name":"duplicate"}]',
    b'[{"name":"invalid name"}]',
    b'[{"name":"valid","annotations":{"readOnlyHint":"true"}}]',
    b'[{"name":"valid","inputSchema":{"default":' + b"[" * 100 + b"0" + b"]" * 100 + b'}}]',
])
def test_manifest_http_and_cli_reject_the_same_invalid_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: bytes,
) -> None:
    monkeypatch.setattr(config, "API_TOKEN", "")
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)
    manifest = tmp_path / "tools.json"
    manifest.write_bytes(payload)
    assert TestClient(app).post("/audit/manifest", content=payload).status_code == 422
    assert cli.main(["audit-tools", str(manifest)]) == 2


def test_deep_chain_input_is_controlled(tmp_path: Path) -> None:
    chain = tmp_path / "chain.json"
    chain.write_bytes(b'{"chain":"candidate","other":' + b"[" * 100 + b"0" + b"]" * 100 + b"}")
    with pytest.raises(DelegationError, match="invalid delegation chain input"):
        cli._read_chain_input(str(chain))


def test_inline_chain_can_exceed_a_filename_component() -> None:
    envelope = "dGVzdA" * 200
    assert cli._read_chain_input(envelope) == envelope


def test_manifest_follows_compositions_and_local_refs_and_reports_unresolved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config, "API_TOKEN", "")
    monkeypatch.delenv("TRIPWIRE_API_TOKEN", raising=False)
    tools = [
        {"name": "request", "inputSchema": {
            "allOf": [{"$ref": "#/$defs/operation"}],
            "$defs": {"operation": {"anyOf": [{"properties": {
                "http_method": {"oneOf": [{"$ref": "#/definitions/verbs~1all"}]},
                "endpoint": {"type": "string"},
            }}]}},
            "definitions": {"verbs/all": {"enum": ["GET", "PATCH"]}},
        }},
        {"name": "pending", "inputSchema": {"$ref": "#/$defs/missing"}},
        {"name": "recursive", "inputSchema": {"$ref": "#"}},
    ]
    result = TestClient(app).post("/audit/manifest", json=tools).json()
    assert result["outbound_sink_tools"] == ["request"]
    assert result["mutation_review_tools"] == ["pending", "recursive"]
    assert result["suggested_profile"]["json"]["url_arg_keys"] == ["endpoint"]


@pytest.mark.parametrize(("section", "field"), [("tasks", "max_task_ttl_s"), ("skills", "max_catalog_ttl_s")])
def test_large_integer_ttls_raise_policy_error(tmp_path: Path, section: str, field: str) -> None:
    config_path = tmp_path / "policy.toml"
    config_path.write_text(
        f'[downstream]\ncommand = ["python", "tools_server.py"]\n[{section}]\n{field} = {10**400}\n',
        encoding="utf-8",
    )
    with pytest.raises(policy.PolicyError, match=field):
        policy.load_policy(config_path)


@pytest.mark.parametrize("command", ["delegate-keygen", "checkpoint-keygen"])
def test_cli_private_key_creation_uses_restricted_non_overwriting_writer(tmp_path: Path, command: str) -> None:
    private, public = tmp_path / "private.pem", tmp_path / "public.pem"
    args = [command, "--private-key", str(private), "--public-key", str(public)]
    assert cli.main(args) == 0
    assert load_private_key(private) is not None
    if os.name == "posix":
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
    before = (private.read_bytes(), public.read_bytes())
    assert cli.main(args) != 0
    assert before == (private.read_bytes(), public.read_bytes())


def test_docker_runtime_copy_permissions_and_pins() -> None:
    root = Path(__file__).resolve().parents[1]
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    runtime = dockerfile.split("FROM python:", 1)[1]
    assert "COPY . ." not in runtime
    for path in ("tripwire/", "detect/", "api/", "schemas/", "ml/", "sandbox/", "ui/dist", "requirements.txt"):
        assert any(path in line for line in runtime.splitlines() if line.startswith("COPY "))
    assert "chown -R tripwire:tripwire /app/logs /app/sandbox" in runtime
    assert "USER tripwire" in runtime
    ignores = (root / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for pattern in ("**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.jks", "**/.env", "**/.env.*"):
        assert pattern in ignores
    workflow = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "\npermissions:\n  contents: read\n" in workflow
    assert all(re.search(r"@sha256:[0-9a-f]{64}\b", line) for line in dockerfile.splitlines() if line.startswith("FROM "))
    assert all(re.search(r"@[0-9a-f]{40}\b", line) for line in workflow.splitlines() if "uses: actions/" in line)
