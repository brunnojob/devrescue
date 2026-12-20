# DevRescue CLI and GitHub Action

The CLI runs locally with Node.js 22. It does not connect to a service, upload
logs, or execute suggested commands. It shares the workbench's deterministic
signature analyzer; unrecognized errors may produce no findings.

```sh
node bin/devrescue.js analyze ./ci.log --markdown
node bin/devrescue.js analyze ./ci.log --json
node bin/devrescue.js analyze ./ci.log --markdown --fail-on-findings
```

Input must be a regular UTF-8 file no larger than 2 MiB (2,097,152 bytes).
Reports include grouped findings, available locations, line references,
probable causes, suggested commands, and warnings. They exclude the full log.
Redaction is pattern-based, not a guarantee that every possible secret is found;
review reports before sharing them.

Exit codes:

- `0`: analysis completed (including findings, unless fail mode is enabled).
- `1`: at least one supported finding with `--fail-on-findings`.
- `2`: invalid arguments, invalid encoding, oversized input, or a read error.

## Use in a workflow

The root Action uses its own 20-rule engine. This example pins an earlier source snapshot. Use a reviewed full release commit when the fixes are available.

```yaml
- uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
  with:
    persist-credentials: false
- name: Diagnose an existing CI log
  if: always()
  uses: brunnojob/devrescue@57ad22588211cd3bb60c18e7fbdd70ab9bb7337d # 0.1.0 source snapshot
  with:
    log-path: ./ci.log
    fail-on-findings: "false"
```

The preceding workflow steps must create `ci.log`; this action does not capture
other steps' logs automatically. The sanitized Markdown report is printed and
appended to the GitHub job summary. The path must stay inside the workspace. The web companion has 21 rules. Both use a 2 MiB limit. See [analysis limits and export changes](../../../docs/LIMITATIONS.md).

## Prepare a release

Run these commands inside apps/web.

~~~sh
npm ci
npm run cli:compile
npm test
node bin/devrescue.js --help
~~~

Commit the generated bin/analyzer.cjs alongside its TypeScript source. Tests compare both files. Action consumers do not need TypeScript or a package installation.
