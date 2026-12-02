# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through a [GitHub security advisory](https://github.com/SivaSaiKrishnaSuryadevara/docker-mcp-guardian/security/advisories/new). Do not open a public issue, pull request, or discussion for an unfixed vulnerability.

Include what an attacker controls (the agent's tool arguments, a container's logs or labels, the server's environment), the steps to reproduce, and the impact. A failing test case is the most useful form.

You can expect an acknowledgement within 5 business days and an assessment within 14 days. Fixes are developed in the private advisory, released, and then disclosed with credit to the reporter unless you prefer otherwise.

## Supported versions

| Version | Supported |
|---|---|
| `main` | Yes |
| Latest release | Yes |
| Older releases | No; upgrade to the latest release |

## Threat model

The full model is in [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md). In short:

**Guardian defends against** an LLM agent, or content an agent reads, steering the agent beyond the four tools Guardian exposes. In scope:

- bypassing the read-only write gate or the restart deny and allow policy
- tool arguments that reach the Docker API unvalidated
- secrets returned that the tools are documented to withhold, such as environment variable values
- tool calls that hang the server, exhaust its memory, or corrupt the stdio JSON-RPC stream
- Guardian connecting to the rootful Docker socket without `DOCKER_HOST` or `GUARDIAN_ALLOW_ROOTFUL`

**Out of scope:**

- Anyone who can already set Guardian's environment or open the Docker socket directly. Docker API access is root-equivalent, and Guardian is not a socket proxy.
- Secrets that containers write to their own logs. `get_container_logs` returns log lines verbatim; this is a documented limitation.
- Vulnerabilities in Docker, the MCP client, or third-party dependencies, unless Guardian's use of them makes the issue exploitable. Please report those upstream.
