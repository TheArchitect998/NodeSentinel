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

NodeSentinel combines system metrics, Docker status, security events,
availability checks and notifications in one dashboard. Lightweight agents
monitor your hosts while your data stays in your infrastructure. Linux AMD64
and ARM64 are supported.

## Get Started

- [Quick start](https://nodesentinel.de/en/docs/quick-start/)
- [Docker Compose, Dockhand and Portainer](https://nodesentinel.de/en/docs/docker/)
- [Native installation with systemd](https://nodesentinel.de/en/docs/native/)
- [Full documentation in English](https://nodesentinel.de/en/docs/) or
  [German](https://nodesentinel.de/docs/)

The documentation covers configuration, local and OIDC users, notifications,
backups and updates. Its source is maintained in
[`nodesentinel-site`](https://github.com/TheArchitect998/nodesentinel-site).

## Development

Run Go tests with `go test ./...`. For browser tests, run `npm ci`,
`npx playwright install chromium` and `npm run test:browser`.

AI coding assistants contribute to the code, tests and documentation.
Architectural and security decisions, review and releases remain under human
control. AI assistance is disclosed in commit co-author trailers.

## Security and License

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Other bug reports and ideas are welcome as
[GitHub issues](https://github.com/TheArchitect998/NodeSentinel/issues).

NodeSentinel is licensed under the [Apache License 2.0](LICENSE).
