# Releasing Mora (`tripwire-mcp`)

For [Mora v1.7.0](https://github.com/mithilpillai10/mora/releases/tag/v1.7.0), compare the published artifacts with the checksums from the tagged workflow run.

[Mora v1.6.0](https://github.com/mithilpillai10/mora/releases/tag/v1.6.0) was published on December 24, 2026 from [commit `9f7749c`](https://github.com/mithilpillai10/mora/commit/9f7749cf9bef00efed016e75aa51a64eae79fb6f). The [release run](https://github.com/mithilpillai10/mora/actions/runs/51597061155) built and verified the Python distributions and container before publishing them. The GitHub Release lists the SHA-256 digests for all three artifacts.

## Distribution targets

| Channel | Identifier | Auth mechanism | GitHub environment | Release version |
|---|---|---|---|---|
| PyPI | `tripwire-mcp` (`mora` primary CLI, `tripwire` alias) | OIDC Trusted Publishing (`id-token: write`, no API tokens) | `pypi` | [1.7.0](https://pypi.org/project/tripwire-mcp/1.7.0/) |
| GHCR | `ghcr.io/mithilpillai10/mora` (`<version>`, `v<version>`, `<major>.<minor>`, `latest`) | `GITHUB_TOKEN` (`packages: write`) | `ghcr` | [1.7.0](https://github.com/mithilpillai10/mora/pkgs/container/mora) |

## Maintainer checks before each release

### 1. PyPI Trusted Publisher (OIDC)

The `tripwire-mcp` project already exists. Verify its Trusted Publisher under the project's **Publishing** settings.

- **PyPI Project Name:** `tripwire-mcp`
- **Owner:** `mithilpillai10`
- **Repository name:** `mora`
- **Workflow name:** `release.yml`
- **Environment name:** `pypi`

Do **not** create or store `PYPI_API_TOKEN` in GitHub Secrets. The `publish-pypi` job has no checkout step and requests only job-scoped `id-token: write`.

### 2. GitHub environments

Under repository **Settings → Environments**, verify the required reviewers and allowed deployment tags for both `pypi` and `ghcr`. If either environment is restricted to the exact `v1.6.0` tag, add the next approved release tag before pushing it. Keep both deployments subject to review.

### 3. GHCR visibility & linking

- Verify the public package remains linked to `mithilpillai10/mora` (the image carries `org.opencontainers.image.source=https://github.com/mithilpillai10/mora`).
- Confirm Repository Settings → Actions → General → **Workflow permissions** allows read-only default token permissions (the workflow sets top-level `permissions: {}` and grants `packages: write` only to `publish-ghcr`).

## Release gates (fail-closed)

Before tagging `vX.Y.Z`:

1. Update `[project].version` in `pyproject.toml` and `version` in `frontend/package.json` to `X.Y.Z` (and keep `api/main.py` FastAPI `version` in sync).
2. Merge the release changes and verify `main` CI (`.github/workflows/ci.yml`) on the exact commit to tag.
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

## Approval and post-publication checks

1. Open the `Release` run for the pushed tag. Verify the commit and both builds, then review the `pypi` and `ghcr` deployments. Confirm that both publish jobs succeed.
2. Download the wheel and source archive from PyPI and compare their SHA-256 hashes with the verified release checksums. Install the wheel in a fresh virtual environment outside the checkout. Run `mora --help` and `tripwire --help`.
3. Pull the versioned GHCR image anonymously. Compare its digest with the publish log and its OCI revision with the tagged commit. Follow the [Docker guide](DOCKER.md) to check the Workbench and `/health`.
4. Publish the GitHub Release using the existing tag. Include installation instructions, artifact digests and the changelog. Confirm the stable release is marked **Latest**.

The PyPI description comes from the README packaged at build time. The 1.6.0 description still contains the earlier publication notice. The v1.7.0 README points directly to the versioned packages. Verify both wheel `METADATA` and sdist `PKG-INFO` descriptions and confirm rendered PyPI metadata after tagging. Keep the published 1.6.0 files and tag unchanged.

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
