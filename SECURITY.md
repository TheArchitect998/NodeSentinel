# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| main    | ✅ Supported       |
| older   | ❌ Not supported   |

Security fixes are applied to `main`. Please include the affected release or
commit when reporting an issue; older releases are not maintained separately.

## Reporting a Vulnerability

Please report security vulnerabilities **privately** — do not open a public GitHub issue.

Use GitHub's private vulnerability reporting:

1. Go to the **Security** tab of this repository
2. Click **Report a vulnerability**

Alternatively, contact the maintainer directly via the email listed on their GitHub profile.

Please include:

- A description of the issue and its potential impact
- Steps to reproduce (or a proof of concept)
- The affected file, endpoint, or configuration

You can expect a response within a few days. Coordinated disclosure is appreciated — please give us time to fix the issue.

## Scope

NodeSentinel is designed to run **inside a trusted home network (LAN)**. It is not intended to be exposed directly to the public internet.

Security issues caused by exposing the dashboard or agents to the internet without additional protection (reverse proxy, TLS, firewall rules) are considered misconfiguration rather than a vulnerability — though reports are still welcome.

## Known Security Considerations

- **Agent authentication**: all agents require a valid `NODESENTINEL_AGENT_KEY` with at least 16 characters and no surrounding whitespace. Push connections and pull requests use the `X-Agent-Key` header; configure the matching key for each agent in the dashboard. Use distinct random keys and protect them from disclosure. Previous environment-variable prefixes remain supported for migration.
- **Network access**: in push mode, agents connect to the dashboard using `wss://`; unencrypted `ws://` is allowed only for loopback connections. In pull mode, the dashboard connects to agent URLs over HTTP or HTTPS. Plain HTTP exposes agent keys and data, so use HTTPS or an encrypted tunnel and restrict agent ports to the dashboard host. Use HTTPS for dashboard access, including on a LAN, to protect passwords and session cookies.
- **Dashboard session cookies**: HTTP access remains available for compatibility, but passwords and session cookies sent over HTTP can be intercepted. Use HTTPS for dashboard access, including on a LAN. Session cookies receive the `Secure` attribute when the dashboard detects direct TLS or an HTTPS request forwarded by a trusted proxy. For TLS-terminating proxies, configure `NODESENTINEL_TRUSTED_PROXIES` with only the proxy's source IP addresses or CIDR ranges, ensure the proxy sets `X-Forwarded-Proto` based on the actual client connection, and restrict direct access to the dashboard.
- **OIDC and user access (v2.4.5)**: OIDC is optional and requires an administrator to provision each user by verified email address. On first sign-in, the account is bound to the provider's subject. Administrators can access all servers and settings; regular users are limited to assigned servers and cannot add servers or change global settings. Changes to roles, assignments and account status are enforced on subsequent API requests. The local dashboard password remains an administrator login and should be protected as an emergency access method.
- **OIDC configuration**: use a trusted OIDC provider and protect the client secret. The issuer and callback URLs require HTTPS except for localhost development; register the exact `/api/auth/oidc/callback` redirect with the provider. The authorization-code flow uses state, nonce and PKCE. Sessions are stored in memory and end when the dashboard restarts. See the [configuration documentation](https://nodesentinel.de/en/docs/configuration/) for setup.
- **Local users and administrator OIDC**: initial passwords must be transferred privately and changed at first sign-in. Password resets revoke the affected local sessions. The main administrator may link a verified OIDC email only after confirming the local administrator password; an email already assigned to an OIDC user cannot be reused. Keep the local administrator password available as an emergency access method.
- **OIDC dependency update (v2.4.6)**: the `go-jose` dependency was updated to address reported security vulnerabilities. RSA keys larger than 4096 bits are not accepted by default when parsing JWKs; verify your provider's keys before upgrading. The fix takes effect after updating the dashboard.
- **Native agent privileges**: UFW and Fail2Ban status checks use `sudo`. Restrict sudoers to the required status commands, adapting the supplied template to the service user and host command paths. Docker group or socket access grants extensive host privileges. Journal access can expose sensitive system logs.
- **Container agent privileges**: the Docker socket effectively grants host-root access, even when mounted read-only. The read-only host-root mount may expose sensitive files. Only use trusted images and restrict access to the agent.
- **Optional container security sources**: journal event collection and UFW and Fail2Ban status checks are disabled by default, although the host-root mount may still expose journal files. Enabling collection exposes sensitive logs; additional administrative capabilities are required for status checks. A Fail2Ban socket permits administrative commands, and UFW access using `NET_ADMIN` with host networking can change the host firewall. Review the Docker Compose instructions and grant only the access needed.
- **Fail2Ban event log**: the optional file source needs read access to its configured log and rotated `.1` file, not to the Fail2Ban control socket. A container directory mount can expose other host logs; restrict it as far as practical. Set the agent's timezone to the log's timezone and protect the captured IP addresses.
- **Secrets and state**: protect agent keys, OIDC client secrets, configuration files, notification credentials and the dashboard state directory or volume. Backup archives include settings and notification credentials and are not encrypted; restrict access to them and store downloaded copies securely. The state contains password hashes, OIDC user information and identity bindings, provider credentials and monitoring data. Do not commit credentials or expose configuration files.
