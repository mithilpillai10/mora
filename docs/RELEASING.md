# Releasing Mora (`tripwire-mcp`)

This guide covers maintainer setup and release operations for `.github/workflows/release.yml`. No release is published until a maintainer configures the external trust settings below and pushes a trusted stable version tag (`vX.Y.Z`) to `mithilpillai10/mora`.

## Distribution targets

| Channel | Identifier | Auth mechanism | GitHub environment | Status |
|---|---|---|---|---|
| PyPI | `tripwire-mcp` (`mora` primary CLI, `tripwire` alias) | OIDC Trusted Publishing (`id-token: write`, no API tokens) | `pypi` | Pending first tagged release |
| GHCR | `ghcr.io/mithilpillai10/mora` (`<version>`, `v<version>`, `<major>.<minor>`, `latest`) | `GITHUB_TOKEN` (`packages: write`) | `ghcr` | Pending first tagged release |

## One-time maintainer setup

### 1. PyPI Trusted Publisher (OIDC)

For the first release of a new project on PyPI, register a **pending publisher** under PyPI Account Settings → **Publishing** (or project Settings → **Publishing** if the project already exists):

- **PyPI Project Name:** `tripwire-mcp`
- **Owner:** `mithilpillai10`
- **Repository name:** `mora`
- **Workflow name:** `release.yml`
- **Environment name:** `pypi`

Do **not** create or store `PYPI_API_TOKEN` in GitHub Secrets. The `publish-pypi` job has no checkout step and requests only job-scoped `id-token: write`.

### 2. GitHub environments

Create two environments under GitHub Repository Settings → **Environments**:

1. **`pypi`**
   - Require reviewer approval (recommended for production releases).
   - Restrict deployment branches and tags to tag pattern `v[0-9]*.[0-9]*.[0-9]*` (or exact release tags).
2. **`ghcr`**
   - Optional reviewer approval matching `pypi` so both registries share the same human gate.
   - Restrict deployment tags identically to `pypi`.

### 3. GHCR visibility & linking

The first push to `ghcr.io/mithilpillai10/mora` creates the package under `mithilpillai10`.

- Verify the package is linked to `mithilpillai10/mora` (the image carries `org.opencontainers.image.source=https://github.com/mithilpillai10/mora`).
- New GHCR packages default to **private**. If public pulls without login are desired, change visibility to **Public** under Package settings → **Danger Zone → Change visibility**.
- Confirm Repository Settings → Actions → General → **Workflow permissions** allows read-only default token permissions (the workflow sets top-level `permissions: {}` and grants `packages: write` only to `publish-ghcr`).

## Release gates (fail-closed)

Before tagging `vX.Y.Z`:

1. Update `[project].version` in `pyproject.toml` and `version` in `frontend/package.json` to `X.Y.Z` (and keep `api/main.py` FastAPI `version` in sync).
2. Ensure `main` CI (`.github/workflows/ci.yml`) is green and all PRs are merged.
3. Run locally if desired:
   - `npm --prefix frontend ci && npm --prefix frontend run build`
   - `python scripts/validate_release.py tag --tag vX.Y.Z --ref-type tag --event-name push --repository mithilpillai10/mora`
   - `python -m build && python -m twine check --strict dist/*`
4. Push a stable annotated tag `vX.Y.Z` to `mithilpillai10/mora` (prereleases, leading zeros, build metadata, missing `v`, wrong repository, and version mismatches fail closed in `build-and-verify`).

## Artifact flow (no rebuild on publish)

1. `build-and-verify` (`permissions: contents: read`) validates the tag/repo/version, builds the frontend, runs full `pytest`, builds sdist + wheel, runs `twine check --strict`, rebuilds a wheel from the sdist, verifies archive contents and isolated wheel/sdist installs outside the checkout, writes `SHA256SUMS.txt`, and uploads `python-dist` and `python-dist-checksums`.
2. `build-docker` (`permissions: contents: read`) builds `Dockerfile` once with OCI labels (`source`, `version`, `revision`, `created`, `licenses`), smoke-tests non-root execution, `/health`, `/`, fonts, bundled model/schema/notices, and directory permissions, saves the exact image archive (`mora-image.tar.gz`) plus SHA-256 and image ID, and uploads them.
3. `publish-pypi` (`needs: [build-and-verify, build-docker]`, `environment: pypi`, `permissions: id-token: write`, no checkout) downloads the verified distributions, checks `SHA256SUMS.txt`, and publishes via SHA-pinned `pypa/gh-action-pypi-publish`.
4. `publish-ghcr` (`needs: [build-and-verify, build-docker]`, `environment: ghcr`, `permissions: packages: write`, no checkout) downloads `mora-image.tar.gz`, verifies its SHA-256, image ID, and OCI labels, logs in with `GITHUB_TOKEN`, tags `<version>`, `v<version>`, `<major>.<minor>`, and `latest`, and pushes that exact verified image.

## Partial-publication recovery

Because `publish-pypi` and `publish-ghcr` run as independent jobs gated on the same verified artifacts:

- **PyPI succeeded, GHCR failed (transient error, registry outage, or approval timeout):**
  - Do **not** delete or re-tag the Git tag, and do **not** rebuild locally.
  - Use GitHub Actions **Re-run failed jobs** on the same workflow run so `publish-ghcr` reuses the exact verified `docker-image` artifact.
  - If the 7-day artifact retention has expired, cut a new patch release tag (`vX.Y.(Z+1)`).
- **GHCR succeeded, PyPI failed (before upload completed, e.g., Trusted Publisher mismatch or environment denial):**
  - Fix the PyPI Trusted Publisher or `pypi` environment configuration.
  - Use **Re-run failed jobs** on the same workflow run so `publish-pypi` uploads the exact verified `python-dist` artifact without rebuilding.
- **PyPI succeeded with a bad artifact (PyPI versions are immutable):**
  - PyPI does not allow overwriting or reusing a deleted version filename.
  - **Yank** the broken release on PyPI (do not delete unless legally required), fix the issue on `main`, bump to a new patch version (`vX.Y.(Z+1)`), and run the normal release workflow so both PyPI and GHCR advance together.
  - If `latest` on GHCR pointed to the bad image, re-push the previous good image version tag to `latest` only if immediate rollback is required before the patch release ships.
