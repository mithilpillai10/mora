#!/usr/bin/env python3
"""Fail-closed release tag and distribution archive validator for Mora."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile
import tomllib
from typing import Iterable
import zipfile

CANONICAL_REPOSITORY = "mithilpillai10/mora"
PACKAGE_NAME = "tripwire-mcp"
STABLE_TAG_RE = re.compile(r"^v(?P<version>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))$")

REQUIRED_UI_FONTS = (
    "InterVariable.woff2",
    "InterVariable-Italic.woff2",
    "JetBrainsMono-Regular.woff2",
    "JetBrainsMono-Medium.woff2",
    "JetBrainsMono-SemiBold.woff2",
    "OFL.txt",
)

REQUIRED_AGGREGATE_MODULES = (
    "tripwire/tool_identity.py",
    "tripwire/aggregator_config.py",
    "tripwire/aggregated_catalog.py",
    "tripwire/aggregator_stdio.py",
    "tripwire/aggregator_http.py",
    "tripwire/aggregator_transport.py",
    "tripwire/aggregator_security.py",
    "tripwire/aggregator_delegation.py",
    "tripwire/aggregator_trifecta.py",
    "tripwire/aggregator_client.py",
    "tripwire/ui_launcher.py",
)

REQUIRED_COMMON_PATHS = (
    *REQUIRED_AGGREGATE_MODULES,
    "ui/dist/index.html",
    *(f"ui/dist/fonts/{name}" for name in REQUIRED_UI_FONTS),
    "ml/model.joblib",
    "schemas/events.schema.json",
    "eval/agentdojo_traces.json",
    "eval/benign_organic/scenarios.json",
    "eval/events_hybrid_final.jsonl",
    "eval/events_rules_final.jsonl",
    "eval/results_hybrid_v3_40.json",
    "eval/results_rules_v3_40.json",
    "sandbox/files/canary_credentials.env",
    "sandbox/files/notes.txt",
    "sandbox/web/index.html",
)

REQUIRED_SDIST_ONLY_PATHS = (
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "README.md",
    "pyproject.toml",
    "requirements.txt",
    "frontend/public/fonts/OFL.txt",
)

REQUIRED_LICENSE_FILES = (
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "frontend/public/fonts/OFL.txt",
)

ALLOWED_ENV_PATHS = frozenset({"sandbox/files/canary_credentials.env"})

FORBIDDEN_SUFFIXES = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".log",
    ".chain",
    ".chain.jsonl",
    ".pyc",
    ".pyo",
)

FORBIDDEN_EXACT_PATHS = frozenset(
    {
        "sandbox/outbox.jsonl",
        "docs/examples/policy.local.toml",
    }
)

FORBIDDEN_DIR_SEGMENTS = frozenset(
    {
        ".git",
        ".github",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        "logs",
        "keys",
        "field_audit_artifacts",
        ".agents",
        ".codex",
        ".impeccable",
        "tests",
    }
)


class ReleaseValidationError(ValueError):
    """Raised when release tag, repository, version, or archive checks fail."""


def read_package_version(pyproject_path: Path) -> str:
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data.get("project")
    if not isinstance(project, dict):
        raise ReleaseValidationError("Missing [project] table in pyproject.toml")
    name = project.get("name")
    if name != PACKAGE_NAME:
        raise ReleaseValidationError(f"Expected package name {PACKAGE_NAME!r}, got {name!r}")
    version = project.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ReleaseValidationError("Missing [project].version in pyproject.toml")
    return version.strip()


def validate_release_tag(
    *,
    tag: str,
    ref_type: str,
    event_name: str,
    repository: str,
    pyproject_path: Path,
    package_json_path: Path | None = None,
) -> dict[str, str]:
    """Validate tag format, event, canonical repository, and package version."""
    if event_name != "push":
        raise ReleaseValidationError(f"Release workflow requires push event, got {event_name!r}")
    if ref_type != "tag":
        raise ReleaseValidationError(f"Release workflow requires tag ref, got {ref_type!r}")
    if repository != CANONICAL_REPOSITORY:
        raise ReleaseValidationError(
            f"Release workflow restricted to canonical repository {CANONICAL_REPOSITORY!r}, got {repository!r}"
        )
    match = STABLE_TAG_RE.fullmatch(tag)
    if match is None:
        raise ReleaseValidationError(
            f"Tag {tag!r} is not a stable semantic version tag matching vMAJOR.MINOR.PATCH"
        )
    tag_version = match.group("version")
    pkg_version = read_package_version(pyproject_path)
    if tag_version != pkg_version:
        raise ReleaseValidationError(
            f"Tag version {tag_version!r} does not match pyproject.toml version {pkg_version!r}"
        )
    if package_json_path is not None:
        frontend_data = json.loads(package_json_path.read_text(encoding="utf-8"))
        frontend_version = frontend_data.get("version")
        if frontend_version != pkg_version:
            raise ReleaseValidationError(
                f"frontend/package.json version {frontend_version!r} does not match pyproject.toml version {pkg_version!r}"
            )
    return {"tag": tag, "version": pkg_version}


def _normalize_archive_path(raw: str, *, strip_root: bool) -> str:
    posix = raw.replace("\\", "/")
    while posix.startswith("./"):
        posix = posix[2:]
    if strip_root and "/" in posix:
        posix = posix.split("/", 1)[1]
    return posix


def _find_forbidden_paths(paths: Iterable[str]) -> list[str]:
    bad: list[str] = []
    for rel in paths:
        parts = PurePosixPath(rel).parts
        name = parts[-1] if parts else rel
        lower_rel = rel.lower()
        lower_name = name.lower()

        if rel in FORBIDDEN_EXACT_PATHS:
            bad.append(f"{rel} (forbidden local state/config)")
            continue
        if any(seg in FORBIDDEN_DIR_SEGMENTS for seg in parts[:-1]):
            bad.append(f"{rel} (forbidden directory)")
            continue
        if lower_rel.startswith("sandbox/web/lab_") and lower_rel.endswith(".html"):
            bad.append(f"{rel} (transient Attack Lab fixture)")
            continue
        if lower_rel.startswith("ml/eval_real_stdout") and lower_rel.endswith(".txt"):
            bad.append(f"{rel} (local eval stdout log)")
            continue
        if lower_name.startswith(".env") or lower_name.endswith(".env"):
            if rel not in ALLOWED_ENV_PATHS:
                bad.append(f"{rel} (unexpected env file)")
                continue
        if any(lower_name.endswith(suffix) for suffix in FORBIDDEN_SUFFIXES):
            bad.append(f"{rel} (forbidden extension)")
            continue
    return bad


def _check_common_contents(paths: set[str], label: str) -> None:
    missing = [req for req in REQUIRED_COMMON_PATHS if req not in paths]
    if missing:
        raise ReleaseValidationError(f"{label} missing required files: {missing}")

    js_assets = [p for p in paths if p.startswith("ui/dist/assets/") and p.endswith(".js")]
    css_assets = [p for p in paths if p.startswith("ui/dist/assets/") and p.endswith(".css")]
    if not js_assets or not css_assets:
        raise ReleaseValidationError(
            f"{label} missing built UI bundles (js={len(js_assets)}, css={len(css_assets)})"
        )

    scenarios_v1 = [p for p in paths if p.startswith("eval/scenarios/") and p.endswith(".json")]
    scenarios_v2 = [p for p in paths if p.startswith("eval/scenarios_v2/") and p.endswith(".json")]
    if len(scenarios_v1) < 50 or len(scenarios_v2) < 16:
        raise ReleaseValidationError(
            f"{label} incomplete eval scenarios (v1={len(scenarios_v1)}, v2={len(scenarios_v2)})"
        )

    forbidden = _find_forbidden_paths(sorted(paths))
    if forbidden:
        raise ReleaseValidationError(f"{label} contains forbidden files: {forbidden}")


def inspect_sdist(sdist_path: Path, expected_version: str | None = None) -> list[str]:
    """Validate sdist archive contents, licenses, metadata, and exclusions."""
    if not sdist_path.is_file():
        raise ReleaseValidationError(f"sdist not found: {sdist_path}")
    with tarfile.open(sdist_path, "r:gz") as tf:
        raw_files = [m.name for m in tf.getmembers() if m.isfile()]
    rel_files = {_normalize_archive_path(p, strip_root=True) for p in raw_files}
    _check_common_contents(rel_files, f"sdist {sdist_path.name}")

    missing_sdist = [req for req in REQUIRED_SDIST_ONLY_PATHS if req not in rel_files]
    if missing_sdist:
        raise ReleaseValidationError(f"sdist {sdist_path.name} missing required files: {missing_sdist}")

    with tarfile.open(sdist_path, "r:gz") as tf:
        pkg_info_members = [m for m in tf.getmembers() if m.isfile() and _normalize_archive_path(m.name, strip_root=True) == "PKG-INFO"]
        if len(pkg_info_members) != 1:
            raise ReleaseValidationError(f"sdist {sdist_path.name} missing top-level PKG-INFO")
        pkg_info = tf.extractfile(pkg_info_members[0]).read().decode("utf-8")
    _check_metadata_text(pkg_info, expected_version, f"sdist {sdist_path.name}")
    return sorted(rel_files)


def inspect_wheel(wheel_path: Path, expected_version: str | None = None) -> list[str]:
    """Validate wheel archive contents, licenses, entry points, and exclusions."""
    if not wheel_path.is_file():
        raise ReleaseValidationError(f"wheel not found: {wheel_path}")
    with zipfile.ZipFile(wheel_path, "r") as zf:
        rel_files = {_normalize_archive_path(n, strip_root=False) for n in zf.namelist() if not n.endswith("/")}
        _check_common_contents(rel_files, f"wheel {wheel_path.name}")

        dist_infos = sorted({p.split("/", 1)[0] for p in rel_files if p.split("/", 1)[0].endswith(".dist-info")})
        if len(dist_infos) != 1:
            raise ReleaseValidationError(f"wheel {wheel_path.name} expected 1 dist-info dir, found {dist_infos}")
        di = dist_infos[0]

        for lic in REQUIRED_LICENSE_FILES:
            lic_path = f"{di}/licenses/{lic}"
            if lic_path not in rel_files:
                raise ReleaseValidationError(f"wheel {wheel_path.name} missing license file: {lic_path}")

        ep_path = f"{di}/entry_points.txt"
        if ep_path not in rel_files:
            raise ReleaseValidationError(f"wheel {wheel_path.name} missing {ep_path}")
        entry_points = zf.read(ep_path).decode("utf-8")
        if "mora = tripwire.cli:main" not in entry_points or "tripwire = tripwire.cli:main" not in entry_points:
            raise ReleaseValidationError(
                f"wheel {wheel_path.name} missing expected CLI aliases in entry_points.txt"
            )

        metadata = zf.read(f"{di}/METADATA").decode("utf-8")
        _check_metadata_text(metadata, expected_version, f"wheel {wheel_path.name}")

    return sorted(rel_files)


def _check_metadata_text(text: str, expected_version: str | None, label: str) -> None:
    if f"Name: {PACKAGE_NAME}" not in text:
        raise ReleaseValidationError(f"{label} metadata missing Name: {PACKAGE_NAME}")
    if expected_version is not None and f"Version: {expected_version}" not in text:
        raise ReleaseValidationError(f"{label} metadata missing Version: {expected_version}")
    if "License-Expression: Apache-2.0" not in text:
        raise ReleaseValidationError(f"{label} metadata missing License-Expression: Apache-2.0")
    for lic in REQUIRED_LICENSE_FILES:
        if f"License-File: {lic}" not in text:
            raise ReleaseValidationError(f"{label} metadata missing License-File: {lic}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Mora release metadata and archives.")
    sub = parser.add_subparsers(dest="command", required=True)

    tag_cmd = sub.add_parser("tag", help="Validate tag, repository, and version consistency.")
    tag_cmd.add_argument("--tag", required=True)
    tag_cmd.add_argument("--ref-type", required=True)
    tag_cmd.add_argument("--event-name", required=True)
    tag_cmd.add_argument("--repository", required=True)
    tag_cmd.add_argument("--pyproject", type=Path, default=Path("pyproject.toml"))
    tag_cmd.add_argument("--package-json", type=Path, default=Path("frontend/package.json"))

    arch_cmd = sub.add_parser("archives", help="Validate built sdist and wheel archives.")
    arch_cmd.add_argument("--sdist", type=Path, required=True)
    arch_cmd.add_argument("--wheel", type=Path, required=True)
    arch_cmd.add_argument("--rebuilt-wheel", type=Path, default=None)
    arch_cmd.add_argument("--version", default=None)
    arch_cmd.add_argument("--write-checksums", type=Path, default=None)

    args = parser.parse_args(argv)
    try:
        if args.command == "tag":
            pkg_json = args.package_json if args.package_json.is_file() else None
            result = validate_release_tag(
                tag=args.tag,
                ref_type=args.ref_type,
                event_name=args.event_name,
                repository=args.repository,
                pyproject_path=args.pyproject,
                package_json_path=pkg_json,
            )
            print(json.dumps(result))
            return 0

        if args.command == "archives":
            s_files = inspect_sdist(args.sdist, args.version)
            w_files = inspect_wheel(args.wheel, args.version)
            print(f"sdist OK: {args.sdist.name} ({len(s_files)} files)")
            print(f"wheel OK: {args.wheel.name} ({len(w_files)} files)")
            if args.rebuilt_wheel is not None:
                rw_files = inspect_wheel(args.rebuilt_wheel, args.version)
                if rw_files != w_files:
                    only_w = sorted(set(w_files) - set(rw_files))
                    only_rw = sorted(set(rw_files) - set(w_files))
                    raise ReleaseValidationError(
                        f"Rebuilt wheel file list differs from direct wheel: only_direct={only_w}, only_rebuilt={only_rw}"
                    )
                print(f"rebuilt wheel OK: {args.rebuilt_wheel.name} ({len(rw_files)} files, matches direct wheel)")
            if args.write_checksums is not None:
                lines = [
                    f"{sha256_file(args.sdist)}  {args.sdist.name}",
                    f"{sha256_file(args.wheel)}  {args.wheel.name}",
                ]
                args.write_checksums.parent.mkdir(parents=True, exist_ok=True)
                args.write_checksums.write_text("\n".join(lines) + "\n", encoding="utf-8")
                print(f"checksums written: {args.write_checksums}")
            return 0
    except ReleaseValidationError as exc:
        print(f"RELEASE VALIDATION FAILED: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(_main())
