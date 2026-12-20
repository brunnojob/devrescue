# Changelog

## Unreleased

- Group and compare omitted paths privately using the original logs. Distinct files at the same line remain separate.
- Breaking CLI preview change. Migrate `doctor` and `fix` consumers from file snapshots to version 1 append operations with `delta` and `beforeHash`. Applying a preview verifies the exact allowed edit and original bytes.

- Restrict log, manifest and file handling. Keep ignore-file contents out of previews and append each Actions summary once.
- Remove raw evidence from reports. Root sanitizedLog is empty. Web and companion exports use report-local IDs, line references, a null generatedAt and a truncation indicator.
- Keep local workbench history, preferences and the session fallback in memory. Account cookies and explicit server sync remain separate.
- Pin Actions, isolate publication jobs and refresh existing web dependencies, including Vite and Zod.
