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

The Docker images include the project license in `/licenses/` and Go
dependency license texts in `/licenses/third_party/go/`, with a license report
in `/licenses/third_party/go-licenses.csv`. Go's standard-library and vendored
module licenses are included separately in `go/go-standard-library/`. The
dashboard currently ships static frontend files rather than an npm bundle;
Playwright is used only for tests. The activity icon's geometry matches Feather,
but its origin is unverified; Feather's license is included as a precaution
in `/licenses/third_party/icons/feather/` in the dashboard image. The provenance
and licensing of the other inline dashboard icons still need verification.
Debian package copyright and license
information is available under `/usr/share/doc/` and `/usr/share/common-licenses/`
in each image. The Debian base and installed packages include GPL- and LGPL-licensed components;
the agent also includes GPL-licensed fail2ban, ufw and smartmontools.
