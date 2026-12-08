<p align="center">
  <img src="assets/brand/nodesentinel-logo.png" alt="NodeSentinel" width="560">
</p>

<p align="center">
  <strong>Self-hosted monitoring for Linux systems and containers.</strong>
</p>

<p align="center">
  <a href="https://nodesentinel.de"><strong>Website</strong></a>
  ·
  <a href="https://nodesentinel.de/en/docs/"><strong>Documentation</strong></a>
  ·
  <a href="https://github.com/TheArchitect998/NodeSentinel/releases"><strong>Releases</strong></a>
</p>

## Overview

NodeSentinel brings metrics, Docker status, security information, availability
checks, and notifications together in a single dashboard. Agents collect data
from monitored hosts, while all measurements and settings remain within your
own infrastructure.

The dashboard is available in English and German. This README links to the
English documentation; a German documentation version is also available.

## Who Is NodeSentinel For?

- Homelab operators and self-hosters
- Small server and Raspberry Pi environments
- Administrators of personal or small business Linux infrastructure
- Users who need lightweight monitoring without a mandatory cloud service or
  telemetry

Linux on **AMD64 and ARM64** is supported.

## Installation

Choose the installation method that fits your environment:

| Method | Best for | Guide |
| --- | --- | --- |
| **Docker Compose** | The fastest setup with prebuilt multi-architecture images | [Docker installation](https://nodesentinel.de/en/docs/docker/) |
| **Dockhand or Portainer** | Running and updating through an existing container web interface | [Stack installation](https://nodesentinel.de/en/docs/docker/#dockhand-oder-portainer) |
| **Native with systemd** | Running as a Go binary directly on Linux hosts | [Native installation](https://nodesentinel.de/en/docs/native/) |

The recommended starting point is the [quick start guide](https://nodesentinel.de/en/docs/quick-start/).

The dashboard serves its logo and shortcut icons from `frontend/icons/`. For a
native installation or update, keep this directory alongside
`frontend/index.html` and use the matching dashboard binary.

## Documentation

The complete, up-to-date documentation is maintained in the
[`nodesentinel-site`](https://github.com/TheArchitect998/nodesentinel-site)
repository and published at **https://nodesentinel.de/en/docs/**.

- [Quick start](https://nodesentinel.de/en/docs/quick-start/)
- [Docker Compose](https://nodesentinel.de/en/docs/docker/)
- [Native installation](https://nodesentinel.de/en/docs/native/)
- [Configuration](https://nodesentinel.de/en/docs/configuration/)
- [Reverse proxy and HTTPS](https://nodesentinel.de/en/docs/reverse-proxy/)

## Daily Reachability Reports

When daily reports are enabled, NodeSentinel sends a separate summary for active
reachability checks once per local calendar day. It includes recorded versus
expected probes, success counts, availability, average response time, and recent
or ongoing outages. Disabled and removed checks are excluded. Notification text
currently follows the existing German daily-report format.

## Process Monitoring and Backups

The agent can monitor explicitly selected host processes in addition to
containers. Set `NODESENTINEL_MONITORED_PROCESSES` to comma-separated
`service=process|process` entries, using exact Linux process names; for example:

```text
duplicati=duplicati-server,nextcloud=php-fpm|apache2
```

For the Docker agent, set `HOST_PROC=/host/proc`. The provided agent Compose
file already mounts host `/proc` read-only. Process monitoring is opt-in and
requires no additional capabilities. CPU, memory, process count, and running
state are shown on the dashboard; CPU and memory history is retained for 30
days.

The dashboard creates a backup at startup and once per day, retaining the
latest seven archives in `$STATE_DIR/backups` (default
`/opt/nodesentinel/state/backups`). You can also create or download a backup
from **Settings**. A restore is validated and scheduled for the next NodeSentinel
start so open SQLite databases are never replaced while in use. Backups include
settings and notification credentials; archives are not encrypted, so protect
the state directory and any downloaded copies accordingly.

## OIDC Users

OIDC login is optional. Configure `NODESENTINEL_OIDC_ISSUER_URL`,
`NODESENTINEL_OIDC_CLIENT_ID`, `NODESENTINEL_OIDC_CLIENT_SECRET`, and
`NODESENTINEL_OIDC_REDIRECT_URL` in the dashboard environment. The redirect
URL must end in `/api/auth/oidc/callback`; use HTTPS except for localhost
development. The Docker Compose service passes these variables through.

An administrator must first create each OIDC user in **User management** using
the user's verified email address, then assign the servers they may monitor.
Users cannot add servers or change global settings. The existing local
dashboard password remains available as an emergency administrator login.

## Development Checks

Run the Go tests with `go test ./...`. Browser regression tests use Playwright:
run `npm ci`, install Chromium with `npx playwright install chromium`, then run
`npm run test:browser`.

## How NodeSentinel Is Made

AI coding assistants contribute to NodeSentinel's code, tests, and
documentation. I make the architectural and security decisions, review
the changes, and decide what gets released. Going forward, AI assistance
will be disclosed in commit co-author trailers.

I run NodeSentinel in my homelab and test every release there before
publishing.

To keep the project easy to review:

- The codebase is deliberately small: a Go dashboard and agent, SQLite,
  and a frontend without a framework.
- Releases are tested end to end on fresh machines across the Docker,
  native/systemd, and update paths.
- Security-relevant design choices and configuration guidance are
  documented in the [security documentation](https://nodesentinel.de/en/docs/security/)
  and [SECURITY.md](SECURITY.md).

Bug reports and ideas are welcome as GitHub issues. Security
vulnerabilities: please report privately (see SECURITY.md above).

## Version and Release Notes

**Current stable version: `v2.4.4`**

Version `v2.4.4` adds per-sensor alert and recovery thresholds and delays,
host-process monitoring with history, automatic backups and validated restores,
and daily reachability reports. Changes, known limitations, and previous
versions are available in the
[GitHub releases](https://github.com/TheArchitect998/NodeSentinel/releases)
and [version tags](https://github.com/TheArchitect998/NodeSentinel/tags).

## License

NodeSentinel is licensed under the [Apache License 2.0](LICENSE).
