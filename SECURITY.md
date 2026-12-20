# Security

Use GitHub private vulnerability reporting when enabled for this repository. Never include real credentials or incident logs in public issues.

The analyzer executes no log content or suggested commands. Redaction is heuristic: review reports before sharing. Cloud uploads are explicit and contain derived reports, not full logs.

The native API validates payloads and origin, uses per-user hashed sessions and CSRF, and scopes SQL operations by user. New passwords use salted PBKDF2-SHA256 with 600,000 iterations; existing hashes retain their encoded iteration count. Direct GitHub OAuth uses state, PKCE and one-use pending records; GitHub tokens are AES-256-GCM encrypted at rest. Infrastructure secrets stay on Azure. Preserve the existing encryption key during migration.

Pages and API use separate origins. HttpOnly secure cross-site cookies are supported, with an in-memory per-user bearer session fallback for browsers blocking third-party cookies. This token is accessible to same-origin scripts; do not embed untrusted scripts or unrelated applications on the same origin. It is not an infrastructure or OAuth token.

TLS certificate verification is mandatory for the existing Azure PostgreSQL host. Do not commit secrets, weaken network controls, or apply SQL migrations automatically. Follow [the Azure guide](docs/AZURE.md) for deployment and live verification. Local and CI tests use synthetic databases; they do not establish production connectivity.

## Supported versions and trust boundaries

Security review covers the current development branch. No support window is confirmed for older releases. If private GitHub reporting is unavailable, ask the maintainer for a secure channel before sending details. Private contact [INSERIR_CONTATO].

Treat logs, repository data, manifests and incoming reports as untrusted. A contributor could expose filenames, spoof a summary or exhaust the runner. Never pass credentials to untrusted jobs. Keep the workspace, the summary destination and parent directories under trusted control. File checks cannot isolate a concurrent local attacker. Review reports before sharing. Names and paths can disclose private data. Bounded signatures do not replace build status, SAST or security review.

| Mode | Minimum GitHub permissions |
| --- | --- |
| CLI, or Action with a pre-existing workspace log | None |
| Checkout, tests and build | contents read |
| Pages deploy on main | pages write, id-token write |
| Manual Azure deploy on main | contents read, id-token write and an approved Azure environment |
| Optional account linking | GitHub OAuth read:user |

The Action reads a workspace file only. Parent traversal and symlinks are rejected. It does not fetch logs, post comments or publish artifacts. The API uses the operator-configured HTTPS origin, GitHub OAuth and api.github.com. Restrict deployment variables and OIDC trust to approved environments. Keep the Pages origin free of unrelated applications.
