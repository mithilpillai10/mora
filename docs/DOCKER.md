# Docker

The image contains the API and scripted benchmark. Local Compose binds the API
to `127.0.0.1` and leaves `TRIPWIRE_API_TOKEN` unset, so requests work without
a token by default. To enable authentication, pass `TRIPWIRE_API_TOKEN` into
the `api` service environment through a local Compose override and recreate the
service. Send `Authorization: Bearer <token>` on protected REST requests.
Public reads include `/`, `/health`, `/assets/*`, and `/fonts/*`. For
WebSocket access, send the Bearer header to `POST /ws/ticket` and connect to
`/ws?ticket=<ticket>` with the single-use ticket within 30 seconds. Keep
the host binding on loopback.

## Build and run (currently available)

From the repository root:

```sh
docker compose build
docker compose up api
```

Expected: the build completes, then Uvicorn reports that it is listening on
`0.0.0.0:8000` inside the container. The host can reach it only at
`http://127.0.0.1:8000`; `http://127.0.0.1:8000/health` should return
`{"status":"ok"}` and the container should become healthy.

## Prebuilt GHCR image (pending publication)

> **Not yet published.** Automated GHCR publishing to `ghcr.io/mithilpillai10/mora` is configured in `.github/workflows/release.yml` and activates on the first trusted stable release tag (`vX.Y.Z`).

Once published, pull a versioned tag (or `latest` for the newest stable release) and keep the host port binding on loopback:

```sh
docker pull ghcr.io/mithilpillai10/mora:v1.6.0
docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/mithilpillai10/mora:v1.6.0
```

Pass `-e TRIPWIRE_API_TOKEN=<token>` when exposing authenticated API access beyond default local checks. The container runs as the unprivileged `tripwire` user with read-only application code under `/app` and writable runtime directories at `/app/logs` and `/app/sandbox`, and includes a built-in `/health` healthcheck and OCI source/version/revision/license labels. See [docs/RELEASING.md](RELEASING.md) for maintainer GHCR visibility and recovery steps.

Run the one-shot scripted benchmark in another terminal:

```sh
docker compose run --rm bench
```

It runs without Ollama or internet access after the image is built.
**The benchmark writes into the checkout through the `./eval` and `./logs`
bind mounts.** It overwrites `eval/results.json` and `eval/results.md` and
writes to `logs/events.jsonl` and `logs/outbox.jsonl`. Use a disposable
checkout to preserve existing reports and logs.
`TRIPWIRE_ML` defaults to `1`; set
`TRIPWIRE_ML=0` to disable the ML stage. To opt into Ollama mode, run
`BENCH_MODE=llm docker compose run --rm bench`; start Ollama on the host and
ensure the configured model is available first. LLM mode writes
`eval/results_llm.json` and `eval/results_llm.md`. The container uses
`http://host.docker.internal:11434` for Ollama.

Stop the API and remove the Compose containers with:

```sh
docker compose down
```

## Windows and WSL2

Run these commands from the repository directory in PowerShell, Windows
Terminal, or a WSL2 shell where Docker Compose is configured. In Docker Desktop,
enable the WSL integration for the distro if running from WSL2. Keep the project
in the environment where the Docker CLI is running so the relative bind mounts
`./logs` and `./eval` resolve to the repository. Ollama must be
reachable from Docker Desktop at `host.docker.internal:11434` for LLM mode.

## Troubleshooting

- **Port 8000 is already in use:** stop the other listener, then rerun
  `docker compose up api`. Keep the published address bound to `127.0.0.1`.
- **Health check is unhealthy:** inspect `docker compose logs api`; verify the
  image built and that the app responds on `/health` inside the container.
- **LLM mode cannot connect:** verify host Ollama is running and listening on
  port 11434. Scripted mode does not require it.
- **Build cannot download dependencies:** dependency installation needs network
  access during the build. Once built, scripted mode makes no internet calls.
- **Bind mount errors on Windows:** ensure Docker Desktop can write to the
  repository's `logs` and `eval` directories.
