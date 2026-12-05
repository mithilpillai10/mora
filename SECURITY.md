# Security policy

## Supported versions

Only the `main` branch is supported.

## Reporting a vulnerability

Please report vulnerabilities through GitHub private vulnerability reporting for this repository. Do not disclose a vulnerability publicly before it has been reviewed.

## Scope and deployment

TripWire is a research prototype for localhost use with sandboxed mock tools and synthetic canary values. Keep production tools, credentials, and data outside the sandbox.

API authentication is optional. The local Compose configuration leaves `TRIPWIRE_API_TOKEN` unset and binds the API to `127.0.0.1`. Set the variable in the API process environment to require a token for protected HTTP routes and the `/ws` WebSocket. Clients can send `Authorization: Bearer <token>` or use the `token` query parameter. The dashboard (`/`), health check (`/health`), and fonts (`/fonts/*`) allow public reads, and HTTP `OPTIONS` requests are exempt.
