# Security policy

## Supported versions

Only the `main` branch is supported.

## Reporting a vulnerability

Open the repository's [Security advisories page](https://github.com/mithilpillai10/mora/security/advisories) and select **Report a vulnerability** to send a private report. If the button is unavailable, open an issue asking for a private security contact and omit the vulnerability details. [GitHub's private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

## Scope and deployment

Mora is a research prototype for localhost use with sandboxed mock tools and synthetic canary values. Keep production tools, credentials, and data outside the sandbox.

## Behavioral policy and audit boundaries

- **Untrusted inputs:** Tool manifests, descriptions, annotations, and generated candidate policies (`state = "candidate"`) are untrusted and never grant authority automatically.
- **Self-reported review and host pinning:** `[review]` labels are not cryptographically signed. Integrity depends on trusted-host file ownership and `--behavior-policy-sha256` pinning (`artifact_digest`). No ambient environment variable or Workbench API activates or hot-reloads a running gateway.
- **Synthetic-only canaries and sensitive logs:** New verdicts identify canary matches with a hash-derived marker ID and encoding and mask call evidence with bounded fragment coverage. Older ledgers retain original contents. Treat event logs, streams, and incident exports as sensitive data.
- **Admission vs. delivery:** Authorization is checked at admission (and handoff in aggregate mode); later cancellation, timeout, or transport failure can leave delivery uncertain.

API authentication is optional. Local Compose binds to `127.0.0.1` and leaves `TRIPWIRE_API_TOKEN` unset. Set it in the API process and send `Authorization: Bearer <token>` on protected REST routes. Public reads include `/`, `/health`, `/assets/*`, and `/fonts/*`. HTTP `OPTIONS` requests are exempt.

For WebSocket access with authentication enabled, send the Bearer header to `POST /ws/ticket`. Connect to `/ws?ticket=<ticket>` using the returned single-use ticket within 30 seconds.
