"""Durable automated checks for Mora packaging, release workflow, Docker, and docs."""

from __future__ import annotations

import importlib.util
import io
import json
from pathlib import Path
import re
import tarfile
import tomllib
import zipfile

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_validator_module():
    script_path = ROOT / "scripts" / "validate_release.py"
    spec = importlib.util.spec_from_file_location("validate_release", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _job_block(workflow_text: str, job_name: str) -> str:
    pattern = re.compile(rf"^  {re.escape(job_name)}:\n(.*?)(?=^  [a-z0-9_-]+:\n|\Z)", re.MULTILINE | re.DOTALL)
    match = pattern.search(workflow_text)
    assert match is not None, f"Missing job {job_name!r} in release.yml"
    return match.group(1)


def test_pyproject_distribution_metadata_and_scripts() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "tripwire-mcp"
    assert project["requires-python"] == ">=3.12"
    assert project["license"] == "Apache-2.0"
    assert set(project["license-files"]) == {
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "frontend/public/fonts/OFL.txt",
    }
    scripts = project["scripts"]
    assert scripts["mora"] == "tripwire.cli:main"
    assert scripts["tripwire"] == "tripwire.cli:main"
    assert list(scripts.keys())[0] == "mora"

    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert "dist/index.html" in pkg_data["ui"]
    assert "dist/assets/*" in pkg_data["ui"]
    assert "dist/fonts/*" in pkg_data["ui"]
    assert "model.joblib" in pkg_data["ml"]
    assert "events.schema.json" in pkg_data["schemas"]

    excludes = data["tool"]["setuptools"]["exclude-package-data"]
    assert "outbox.jsonl" in excludes["sandbox"]
    assert "web/lab_*.html" in excludes["sandbox"]
    for pat in ("*.log", "*.chain", "*.chain.jsonl", "*.pem", "*.key", ".env", ".env.*"):
        assert pat in excludes["*"]


def test_manifest_in_includes_ui_dist_and_excludes_state_and_secrets() -> None:
    text = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    lines = {line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")}
    for expected in (
        "include LICENSE",
        "include THIRD_PARTY_NOTICES.md",
        "include README.md",
        "include requirements.txt",
        "include frontend/public/fonts/OFL.txt",
        "include sandbox/files/canary_credentials.env",
        "recursive-include ui/dist *",
        "prune tests",
        "prune logs",
        "prune keys",
        "prune eval/field_audit_artifacts",
        "exclude sandbox/outbox.jsonl",
        "exclude sandbox/web/lab_*.html",
    ):
        assert expected in lines, f"Missing MANIFEST.in rule: {expected}"


def test_validate_release_tag_accepts_only_canonical_matching_stable_tags(tmp_path: Path) -> None:
    mod = _load_validator_module()
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\nname = "tripwire-mcp"\nversion = "1.5.0"\n', encoding="utf-8")
    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(json.dumps({"name": "mora-workbench", "version": "1.5.0"}), encoding="utf-8")

    ok = mod.validate_release_tag(
        tag="v1.5.0",
        ref_type="tag",
        event_name="push",
        repository="mithilpillai10/mora",
        pyproject_path=pyproject,
        package_json_path=pkg_json,
    )
    assert ok == {"tag": "v1.5.0", "version": "1.5.0"}

    # Negative cases must all fail closed.
    bad_cases = [
        ("1.5.0", "tag", "push", "mithilpillai10/mora"),
        ("v1.5.0-rc1", "tag", "push", "mithilpillai10/mora"),
        ("v1.5.0-alpha.1", "tag", "push", "mithilpillai10/mora"),
        ("v1.5.0a1", "tag", "push", "mithilpillai10/mora"),
        ("v1.5.0+build.1", "tag", "push", "mithilpillai10/mora"),
        ("v01.5.0", "tag", "push", "mithilpillai10/mora"),
        ("v1.5", "tag", "push", "mithilpillai10/mora"),
        ("v1.6.0", "tag", "push", "mithilpillai10/mora"),
        ("v1.5.0", "branch", "push", "mithilpillai10/mora"),
        ("v1.5.0", "tag", "workflow_dispatch", "mithilpillai10/mora"),
        ("v1.5.0", "tag", "push", "attacker/mora"),
    ]
    for tag, ref_type, event_name, repo in bad_cases:
        with pytest.raises(mod.ReleaseValidationError):
            mod.validate_release_tag(
                tag=tag,
                ref_type=ref_type,
                event_name=event_name,
                repository=repo,
                pyproject_path=pyproject,
                package_json_path=pkg_json,
            )

    pkg_json.write_text(json.dumps({"name": "mora-workbench", "version": "1.5.1"}), encoding="utf-8")
    with pytest.raises(mod.ReleaseValidationError):
        mod.validate_release_tag(
            tag="v1.5.0",
            ref_type="tag",
            event_name="push",
            repository="mithilpillai10/mora",
            pyproject_path=pyproject,
            package_json_path=pkg_json,
        )


def test_archive_validator_rejects_forbidden_secrets_and_state(tmp_path: Path) -> None:
    mod = _load_validator_module()
    required = list(mod.REQUIRED_COMMON_PATHS) + [
        "ui/dist/assets/index-test.js",
        "ui/dist/assets/index-test.css",
        *[f"eval/scenarios/S{i:02d}.json" for i in range(50)],
        *[f"eval/scenarios_v2/V{i:02d}.json" for i in range(16)],
    ]

    for bad_path in (
        "sandbox/outbox.jsonl",
        "sandbox/web/lab_deadbeef.html",
        "logs/events.jsonl",
        "keys/signer.pem",
        "tripwire/secret.key",
        ".env",
        "tripwire/.env.local",
        "tests/test_secret.py",
        "eval/field_audit_artifacts/capture.json",
    ):
        wheel_path = tmp_path / "bad.whl"
        with zipfile.ZipFile(wheel_path, "w") as zf:
            for item in required + [bad_path]:
                zf.writestr(item, b"x")
            di = "tripwire_mcp-1.5.0.dist-info"
            zf.writestr(
                f"{di}/METADATA",
                "Metadata-Version: 2.4\nName: tripwire-mcp\nVersion: 1.5.0\n"
                "License-Expression: Apache-2.0\n"
                "License-File: LICENSE\n"
                "License-File: THIRD_PARTY_NOTICES.md\n"
                "License-File: frontend/public/fonts/OFL.txt\n",
            )
            zf.writestr(
                f"{di}/entry_points.txt",
                "[console_scripts]\nmora = tripwire.cli:main\ntripwire = tripwire.cli:main\n",
            )
            for lic in mod.REQUIRED_LICENSE_FILES:
                zf.writestr(f"{di}/licenses/{lic}", b"lic")
        with pytest.raises(mod.ReleaseValidationError):
            mod.inspect_wheel(wheel_path, expected_version="1.5.0")

        sdist_path = tmp_path / "bad.tar.gz"
        with tarfile.open(sdist_path, "w:gz") as tf:
            for item in required + list(mod.REQUIRED_SDIST_ONLY_PATHS) + [bad_path]:
                payload = b"x"
                info = tarfile.TarInfo(name=f"tripwire_mcp-1.5.0/{item}")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            pkg_info = (
                "Metadata-Version: 2.4\nName: tripwire-mcp\nVersion: 1.5.0\n"
                "License-Expression: Apache-2.0\n"
                "License-File: LICENSE\n"
                "License-File: THIRD_PARTY_NOTICES.md\n"
                "License-File: frontend/public/fonts/OFL.txt\n"
            ).encode("utf-8")
            info = tarfile.TarInfo(name="tripwire_mcp-1.5.0/PKG-INFO")
            info.size = len(pkg_info)
            tf.addfile(info, io.BytesIO(pkg_info))
        with pytest.raises(mod.ReleaseValidationError):
            mod.inspect_sdist(sdist_path, expected_version="1.5.0")


def test_release_workflow_least_privilege_pins_and_artifact_flow() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8").replace("\r\n", "\n")

    # Top-level least privilege and tag-only trigger
    assert "\npermissions: {}\n" in text
    assert "cancel-in-progress: false" in text
    assert "tags:\n      - \"v[0-9]*.[0-9]*.[0-9]*\"" in text
    assert "pull_request:" not in text
    assert "workflow_dispatch:" not in text
    assert "PYPI_API_TOKEN" not in text
    assert "password: __token__" not in text

    # Every uses: reference must be pinned to a full 40-hex commit SHA with a version comment.
    uses_lines = [line.strip() for line in text.splitlines() if re.match(r"^\s*-?\s*uses:\s+", line)]
    assert uses_lines, "Expected at least one action reference in release.yml"
    for line in uses_lines:
        assert re.search(r"@[0-9a-f]{40}\s+#\s*v\d+", line), f"Unpinned action reference: {line}"

    # Verify job separation, least privilege, and no checkout/rebuild in publish jobs.
    build_job = _job_block(text, "build-and-verify")
    docker_job = _job_block(text, "build-docker")
    pypi_job = _job_block(text, "publish-pypi")
    ghcr_job = _job_block(text, "publish-ghcr")

    assert "contents: read" in build_job
    assert "id-token:" not in build_job
    assert "packages:" not in build_job
    assert "scripts/validate_release.py" in build_job
    assert "actions/upload-artifact@" in build_job
    assert "name: python-dist" in build_job
    assert "name: python-dist-checksums" in build_job
    assert "github.repository == 'mithilpillai10/mora'" in build_job

    assert "contents: read" in docker_job
    assert "packages:" not in docker_job
    assert "push: false" in docker_job
    assert "name: docker-image" in docker_job
    assert "org.opencontainers.image.source=https://github.com/mithilpillai10/mora" in docker_job
    assert "org.opencontainers.image.version=" in docker_job
    assert "org.opencontainers.image.revision=" in docker_job
    # Every docker run reading Python from stdin MUST pass -i / --interactive so stdin is not EOF.
    docker_stdin_lines = [
        line.strip()
        for line in docker_job.splitlines()
        if re.search(r"docker run\b.*\bpython\d*\s+-\s*<<", line)
    ]
    assert docker_stdin_lines, "Expected docker run stdin Python smoke assertion in build-docker"
    for line in docker_stdin_lines:
        assert re.search(r"(?:^|\s)(?:-[a-zA-Z]*i[a-zA-Z]*|--interactive)(?:\s|$)", line), (
            f"docker run stdin Python command missing -i flag: {line}"
        )
    for expected in (
        "/app/.mora",
        "/app/.mora/locks",
        "0o700",
        "st_uid == uid",
        "st_gid == gid",
        "_canonical_workbench_lock_dir()",
        "os.R_OK | os.W_OK | os.X_OK",
    ):
        assert expected in docker_job, f"Missing lock-dir assertion in build-docker: {expected}"

    assert "needs: [build-and-verify, build-docker]" in pypi_job
    assert "name: pypi" in pypi_job
    assert "id-token: write" in pypi_job
    assert "contents:" not in pypi_job
    assert "packages:" not in pypi_job
    assert "actions/checkout@" not in pypi_job
    assert "pypa/gh-action-pypi-publish@" in pypi_job
    assert "actions/download-artifact@" in pypi_job
    assert "sha256sum -c" in pypi_job

    assert "needs: [build-and-verify, build-docker]" in ghcr_job
    assert "packages: write" in ghcr_job
    assert "contents:" not in ghcr_job
    assert "id-token:" not in ghcr_job
    assert "actions/checkout@" not in ghcr_job
    assert "docker/build-push-action@" not in ghcr_job
    assert "ghcr.io/mithilpillai10/mora" in ghcr_job
    assert "secrets.GITHUB_TOKEN" in ghcr_job
    assert "sha256sum -c" in ghcr_job


def test_ci_workflow_preserved_and_dockerfile_has_oci_and_notices() -> None:
    ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert "\npermissions:\n  contents: read\n" in ci_text
    assert "docker build --file Dockerfile --tag tripwire-mcp:ci ." in ci_text

    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime = dockerfile.split("FROM python:", 1)[1]
    assert "COPY . ." not in runtime
    assert "USER tripwire" in runtime
    assert "HEALTHCHECK" in runtime
    assert "LICENSE" in runtime
    assert "THIRD_PARTY_NOTICES.md" in runtime
    assert "org.opencontainers.image.source=" in runtime
    assert "org.opencontainers.image.licenses=\"Apache-2.0\"" in runtime
    assert re.search(r"mkdir\s+-p\b[^\n]*/app/\.mora/locks\b", runtime), (
        "Dockerfile must pre-create /app/.mora and /app/.mora/locks"
    )
    assert re.search(r"chmod\s+0700\s+/app/\.mora\s+/app/\.mora/locks\b", runtime), (
        "Dockerfile must set 0700 permissions on /app/.mora and /app/.mora/locks"
    )
    assert re.search(r"chown\s+-R\s+tripwire:tripwire\b[^\n]*/app/\.mora\b", runtime), (
        "Dockerfile must chown /app/.mora recursively to tripwire:tripwire"
    )
    assert "chmod -R go-w /app" in runtime
    assert all(re.search(r"@sha256:[0-9a-f]{64}\b", line) for line in dockerfile.splitlines() if line.startswith("FROM "))


def test_distribution_docs_link_published_artifacts_and_install_commands() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    docker_doc = (ROOT / "docs" / "DOCKER.md").read_text(encoding="utf-8")
    releasing_doc = (ROOT / "docs" / "RELEASING.md").read_text(encoding="utf-8")

    # The last published version can differ from the next version under development.
    release = re.search(r"https://github\.com/mithilpillai10/mora/releases/tag/v(\d+\.\d+\.\d+)\)", readme)
    assert release is not None
    version = release.group(1)
    for doc in (readme, docker_doc, releasing_doc):
        assert release.group(0) in doc
        assert "https://github.com/mithilpillai10/mora/pkgs/container/mora" in doc
        for stale in ("not yet published", "pending publication", "pending first tagged release", "once published"):
            assert stale not in doc.lower()
    for doc in (readme, releasing_doc):
        assert f"https://pypi.org/project/tripwire-mcp/{version}/" in doc
    for doc in (readme, docker_doc):
        assert f"docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/mithilpillai10/mora:{version}" in doc
    assert f"python -m pip install tripwire-mcp=={version}" in readme
    assert f"uvx --from tripwire-mcp=={version} mora ui --app" in readme
    assert f"pipx install tripwire-mcp=={version}" in readme
    assert "release-ready" not in readme.lower()
    assert "without writable `site-packages`, override writable runtime paths" not in readme
    assert "config.ensure_directories()" in readme
    assert "BASE_DIR/logs" in readme
    assert "writable package installation directory" in readme
    assert "pwd.getpwuid(os.getuid()).pw_dir/.mora/locks" in readme

    assert f"docker pull ghcr.io/mithilpillai10/mora:{version}" in docker_doc
    assert re.search(r"ghcr\.io/mithilpillai10/mora@sha256:[0-9a-f]{64}\b", docker_doc)

    assert "PyPI Trusted Publisher" in releasing_doc
    assert "tripwire-mcp" in releasing_doc
    assert "release.yml" in releasing_doc
    assert "Partial-publication recovery" in releasing_doc
    assert "GHCR" in releasing_doc


def test_archive_validator_requires_aggregate_client_and_modules(tmp_path: Path) -> None:
    mod = _load_validator_module()
    assert "tripwire/aggregator_client.py" in mod.REQUIRED_AGGREGATE_MODULES
    required = list(mod.REQUIRED_COMMON_PATHS) + [
        "ui/dist/assets/index-test.js",
        "ui/dist/assets/index-test.css",
        *[f"eval/scenarios/S{i:02d}.json" for i in range(50)],
        *[f"eval/scenarios_v2/V{i:02d}.json" for i in range(16)],
    ]
    missing_client = [item for item in required if item != "tripwire/aggregator_client.py"]
    wheel_path = tmp_path / "missing-client.whl"
    with zipfile.ZipFile(wheel_path, "w") as zf:
        for item in missing_client:
            zf.writestr(item, b"x")
        di = "tripwire_mcp-1.5.0.dist-info"
        zf.writestr(
            f"{di}/METADATA",
            "Metadata-Version: 2.4\nName: tripwire-mcp\nVersion: 1.5.0\n"
            "License-Expression: Apache-2.0\n"
            "License-File: LICENSE\n"
            "License-File: THIRD_PARTY_NOTICES.md\n"
            "License-File: frontend/public/fonts/OFL.txt\n",
        )
        zf.writestr(
            f"{di}/entry_points.txt",
            "[console_scripts]\nmora = tripwire.cli:main\ntripwire = tripwire.cli:main\n",
        )
        for lic in mod.REQUIRED_LICENSE_FILES:
            zf.writestr(f"{di}/licenses/{lic}", b"lic")
    with pytest.raises(mod.ReleaseValidationError, match="tripwire/aggregator_client.py"):
        mod.inspect_wheel(wheel_path, expected_version="1.5.0")

    sdist_path = tmp_path / "missing-client.tar.gz"
    with tarfile.open(sdist_path, "w:gz") as tf:
        for item in missing_client + list(mod.REQUIRED_SDIST_ONLY_PATHS):
            payload = b"x"
            info = tarfile.TarInfo(name=f"tripwire_mcp-1.5.0/{item}")
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        pkg_info = (
            "Metadata-Version: 2.4\nName: tripwire-mcp\nVersion: 1.5.0\n"
            "License-Expression: Apache-2.0\n"
            "License-File: LICENSE\n"
            "License-File: THIRD_PARTY_NOTICES.md\n"
            "License-File: frontend/public/fonts/OFL.txt\n"
        ).encode("utf-8")
        info = tarfile.TarInfo(name="tripwire_mcp-1.5.0/PKG-INFO")
        info.size = len(pkg_info)
        tf.addfile(info, io.BytesIO(pkg_info))
    with pytest.raises(mod.ReleaseValidationError, match="tripwire/aggregator_client.py"):
        mod.inspect_sdist(sdist_path, expected_version="1.5.0")


def test_release_workflow_smoke_checks_aggregate_cli_and_modules() -> None:
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
    for expected in (
        "tripwire.aggregator_client",
        "tripwire.aggregator_config",
        "tripwire.aggregated_catalog",
        "tripwire.aggregator_security",
        "tripwire.aggregator_delegation",
        "tripwire.aggregator_trifecta",
        '--aggregator "$agg_cfg" --check',
    ):
        assert expected in text, f"Missing aggregate smoke check in release.yml: {expected}"
