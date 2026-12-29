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

## Prebuilt GHCR image

Pull the [public Mora image](https://github.com/mithilpillai10/mora/pkgs/container/mora)
without signing in or cloning the repository. Bind the host port to loopback.

```sh
docker pull ghcr.io/mithilpillai10/mora:1.7.0
docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/mithilpillai10/mora:1.7.0
```

Open [the Workbench](http://127.0.0.1:8000/) and check
[`/health`](http://127.0.0.1:8000/health) for HTTP 200. Press Ctrl+C to stop the container.

The [v1.7.0 release](https://github.com/mithilpillai10/mora/releases/tag/v1.7.0)
uses the tags `1.7.0` and `v1.7.0`. The `1.7` and `latest` tags can move.
Compare the digest printed by `docker pull` with the digest in the release notes.

### Historical v1.6.0 image

The [v1.6.0 release](https://github.com/mithilpillai10/mora/releases/tag/v1.6.0)
published both `1.6.0` and `v1.6.0`. The `1.6` and `latest` tags can move.
To pull the exact verified image by digest, run

```sh
docker pull ghcr.io/mithilpillai10/mora@sha256:682fe4ab188559bc8399d0aab720ac1b9f5bfe742275485fed5012c70762c821
```

The image runs as the unprivileged `tripwire` user. Application code under
`/app` is read-only for that user. Runtime data goes in `/app/logs` and
`/app/sandbox`. To enable API authentication, set `TRIPWIRE_API_TOKEN` in
your shell and add `-e TRIPWIRE_API_TOKEN` before the image name in `docker run`.
See the [release guide](RELEASING.md) for registry verification and recovery.

## Build and run with Compose

From the repository root:

```sh
docker compose build
docker compose up api
```

Expected: the build completes, then Uvicorn reports that it is listening on
`0.0.0.0:8000` inside the container. The host can reach it only at
`http://127.0.0.1:8000`; `http://127.0.0.1:8000/health` should return
`{"status":"ok"}` and the container should become healthy.

### Run the benchmark with Compose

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
