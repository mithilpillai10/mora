# Security policy

## Supported versions

Only the `main` branch is supported.

## Reporting a vulnerability

Open the repository's [Security advisories page](https://github.com/mithilpillai10/mora/security/advisories) and select **Report a vulnerability** to send a private report. If the button is unavailable, open an issue asking for a private security contact and omit the vulnerability details. [GitHub's private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

## Scope and deployment

Mora is a research prototype for localhost use with sandboxed mock tools and synthetic canary values. Keep production tools, credentials, and data outside the sandbox.

API authentication is optional. Local Compose binds to `127.0.0.1` and leaves `TRIPWIRE_API_TOKEN` unset. Set it in the API process and send `Authorization: Bearer <token>` on protected REST routes. Public reads include `/`, `/health`, `/assets/*`, and `/fonts/*`. HTTP `OPTIONS` requests are exempt.

For WebSocket access with authentication enabled, send the Bearer header to `POST /ws/ticket`. Connect to `/ws?ticket=<ticket>` using the returned single-use ticket within 30 seconds.
