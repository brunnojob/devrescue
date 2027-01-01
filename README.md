<div align="center">
<img src="apps/web/src/assets/devrescue-logo.png" width="100" alt="DevRescue" />

# DevRescue

**Less log noise. Clear evidence. Reviewed fixes.**

[![CI](https://github.com/brunnojob/devrescue/actions/workflows/ci.yml/badge.svg)](https://github.com/brunnojob/devrescue/actions/workflows/ci.yml)
[![Pages](https://github.com/brunnojob/devrescue/actions/workflows/pages.yml/badge.svg)](https://github.com/brunnojob/devrescue/actions/workflows/pages.yml)
[![MIT](https://img.shields.io/badge/license-MIT-91cb58)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-brunnojob-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/brunnojob)

[Open workbench](https://brunnojob.github.io/devrescue/) · [Português](README.pt-BR.md) · [Azure setup](docs/AZURE.md) · [Sponsor](https://github.com/sponsors/brunnojob)
</div>

DevRescue isolates recognizable failures from build, runtime and CI logs, shows the evidence and available file/line, and suggests a concrete next step. It is deterministic, open source, and does not execute suggested commands. It cannot diagnose every failure or guarantee a fix in ten seconds.

## What is included

- **Log analysis:** grouped signatures, evidence references, available source locations, likely causes and commands to review.
- **Diagnosis:** source excerpts supplied by the user, stack-specific hints and a step-by-step repair plan.
- **Compare, checklist and history:** compare two logs, track manual checks, keep opt-in in-memory history, export Markdown/JSON.
- **Eight themes:** Graphite, Dim, Midnight, Forest, Light, Mint, Rose and Sandstone, plus English/Portuguese.
- **Own account API:** email/password accounts, per-user sessions, CSRF, direct GitHub OAuth with PKCE and GitHub Sponsors verification.
- **Azure sync:** explicitly upload a reviewed derived report to the existing PostgreSQL database; raw/full logs stay local.
- **CLI and GitHub Action:** no runtime dependencies for local troubleshooting; the root CLI also checks repository setup and offers a narrowly scoped, reviewed `.env` ignore fix.

## Native GitHub + Azure architecture

| Component | Runs on | Source |
| --- | --- | --- |
| React/Vite interface | GitHub Pages | [`apps/web/src`](apps/web/src) |
| Account, OAuth, sponsorship and report API | Azure App Service, Node.js 22 | [`apps/web/api`](apps/web/api) |
| Existing users, sessions and reports | Azure PostgreSQL with verified TLS | [`apps/web/db`](apps/web/db) |
| Tests and deployment | GitHub Actions | [Workflows](.github/workflows) |
| Funding | GitHub Sponsors | [brunnojob](https://github.com/sponsors/brunnojob) |

The Pages application loads directly, with no iframe or external app-building runtime. Hash routes preserve navigation on Pages; old `/tool.html` links redirect to the native app.

**Deployment status:** the frontend workflow is ready for Pages. The independent Azure API needs the existing runtime's settings, direct GitHub OAuth credentials and OIDC deployment authorization described in [docs/AZURE.md](docs/AZURE.md). A green build does not verify the real database. If the public API URL is not configured, account access displays a setup message. The existing Azure database and schemas are preserved; no remote migration is performed by this change.

GitHub Pro and Developer Program benefits can support the workflow, but Pages serves static files only; it does not host Node or PostgreSQL. No paid Azure resource is automatically created by this repository.

## Local development

```sh
git clone https://github.com/brunnojob/devrescue.git
cd devrescue/apps/web
npm ci
npm run dev
```

Use `/devrescue/` locally. For account features set the public `VITE_API_BASE_URL` in a private `.env.local`; set server secrets in the API process environment as described in the Azure guide. Build and run the independent API with `npm run api:build && npm run api:start`. Keep an existing database encryption key unchanged during migration.

## Dependency-free CLI

From the repository root, with Node.js 22+:

```sh
node bin/devrescue.js analyze examples/build.log --markdown
node bin/devrescue.js analyze examples/build.log --json
node bin/devrescue.js analyze examples/build.log --format sarif > findings.sarif
node bin/devrescue.js analyze examples/build.log --format junit > junit.xml
node bin/devrescue.js analyze examples/build.log --json --output reports/devrescue.json # UTF-8 file, no shell redirection
node bin/devrescue.js analyze examples/build.log --top 3
node bin/devrescue.js analyze examples/build.log --no-color # also honoured via NO_COLOR / non-TTY stdout
npm test 2>&1 | node bin/devrescue.js # pipe a log straight in, no temp file
npm test 2>&1 | node bin/devrescue.js analyze --stdin # explicit; '-' or no file also read stdin
node bin/devrescue.js doctor .
```

The root CLI can write a local SARIF 2.1.0 report (`--format sarif`) or JUnit XML (`--format junit`) to stdout or `--output <file>`. Each grouped finding
includes its occurrence count and first log line. Only supported relative source
paths with a valid line become code locations. Some viewers hide findings without
locations. Review paths before sharing. Nothing is uploaded. You can combine this
format with `--fail-on-findings` (or its alias `--exit-on-error`) to exit with status 1 after writing the report.
Use `--summary-only` for a single line with occurrence and signature counts and the most frequent category.

The root CLI and Action use the repository troubleshooting engine. The web app includes its newer browser analyzer and a separately tested compiled CLI companion under `apps/web/bin`. Both are signature-based; findings may differ. Neither uploads logs or runs suggestions.

## GitHub Action

```yaml
- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
  with:
    persist-credentials: false
- name: Analyze an existing log
  if: always()
  uses: brunnojob/devrescue@v0.1.0
  with:
    log-path: ./ci.log
    fail-on-findings: 'false'
```

Create `ci.log` in an earlier step. The action does not download job logs automatically. It writes sanitized Markdown to the job summary and supports Linux, Windows and macOS, including the older Bash shipped on macOS.

## GitLab CI and CircleCI

Token-free, zero-install examples that run the same dependency-free CLI are in [examples/gitlab-ci.yml](examples/gitlab-ci.yml), [examples/circleci.yml](examples/circleci.yml), [examples/azure-pipelines.yml](examples/azure-pipelines.yml), [examples/bitbucket-pipelines.yml](examples/bitbucket-pipelines.yml) and [examples/Jenkinsfile](examples/Jenkinsfile). Copy any of them to the repository root under its CI name, capture your log as shown, and review the sanitized Markdown report. Suggested commands are printed for review and never executed.

## Validation

```sh
# Root CLI and Action package
npm test
npm run demo
npm pack --dry-run
# Web, database behavior and API boundary
cd apps/web
npm ci
npm test
npm run lint
npm run build
npm run typecheck
npm run api:build
```

Database isolation and trial behavior are tested with PGlite, without touching production. Real Azure connectivity must be checked separately using the deployment guide.

## Privacy and support

Redaction is pattern-based. Review every report before sharing or uploading it. Account features make explicit API calls; browser analysis itself does not send logs to a model or analytics service. See [limitations](docs/LIMITATIONS.md) and [security](SECURITY.md).

Support maintenance through [GitHub Sponsors](https://github.com/sponsors/brunnojob). Hosted access retains the three-hour trial tied to a verified GitHub identity and sponsor access for monthly or confirmed one-time support. Server-side access checks protect report operations. The source and local CLI remain MIT licensed.

## Limits and trust

The root package is `@brunnojob/devrescue` 0.1.0. Registry availability is unconfirmed. With a reviewed checkout, run `npm pack`, then `npx --offline --yes --package ./brunnodev-devrescue-0.1.0.tgz devrescue --help`.

- The root CLI and Action use 59 rules, including Node.js crashes, Python tracebacks, `IndentationError` and pip's externally-managed environment error, Go build diagnostics, failed tests, data races, pytest failures, panic stacks, Terraform error blocks, Rust compiler and Clippy diagnostics, `cargo` and linker failures, C# and .NET test failures, Vite, esbuild and webpack build errors, Jest and Vitest failures, JVM diagnostics, Helm and Kubernetes errors, and Docker build and Compose failures. Use `analyze -`, `analyze --stdin`, or pipe straight into `devrescue` for stdin, `compare before.log after.log` for changes, `doctor . --json` for repository checks and `fix .` for a preview. Only `fix . --apply ignore-env` changes the project. Use trusted, quiescent directories. Existing ignore files get an exclusive backup. Use JSON version 2 for a preview that omits existing ignore rules.
- UTF-8 logs accept 2 MiB, 60,000 lines, 16,384 UTF-16 units per line and up to 200 groups. The root rejects excessive text and stops at the group cap. The browser and companion use 25 rules and flag partial results when line or group limits truncate input. See [limits](docs/LIMITATIONS.md).
- Exit codes are 0 on success, 1 for findings with `--fail-on-findings` or `--exit-on-error` and 2 for invalid input, options or operation. Use the runner's own result for build status. Heuristics cannot replace an audit or SAST.
- The local CLI has no network client, telemetry or child process. Installing Node, packages or Actions can require network access. Analysis writes to stdout, or to a new file selected by `--output`, and appends Markdown once if `GITHUB_STEP_SUMMARY` is set. Treat reports, paths and filenames as sensitive. Reports omit raw evidence. Root JSON keeps `sanitizedLog` empty. The web and companion exports use rule and ordinal IDs, line references and `generatedAt: null` for reproducibility.
- Hosted account checks use the configured API. No logs or source excerpts are synced. Only send a reviewed summary using the explicit upload control. Current analysis state and opt-in history stay in memory. Clear drops local input, results, history and checks. Old browser data, downloaded files and cloud reports require separate deletion.

### CLI comparison and patch migration

`compare` uses the original logs. Paths such as `src/ação.ts` and `src/[id].ts` can appear as `[path omitted]` in reports. Grouping and comparison use private identities in memory. A saved JSON report with omitted paths cannot reconstruct those identities.

Existing scripts can keep using `doctor --json` and `fix`. Both default to the original unversioned JSON shape with full `before` and `after` snapshots. `--json-version 1` explicitly selects this shape. Keep these snapshots local because an ignore file may contain private paths or comments.

Use `doctor . --json --json-version 2` or `fix . --json-version 2` for a report with `schemaVersion: 2`. Each patch contains `version: 2`, `operation: "append"`, `id`, `file`, `exists`, `beforeHash` and `delta`. Append the delta to the validated file. The local `applyPatch(root, patch)` helper accepts either shape and validates file presence, the hash of the original bytes, and the exact allowed addition. Unknown versions, mixed formats, and stale or altered patches are rejected. `fix . --apply ignore-env` keeps its existing write and result behavior.

See [security and minimum permissions](SECURITY.md) before using unfamiliar repositories, logs or account services.
