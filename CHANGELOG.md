# Changelog

## Unreleased

- Report missing Go modules and packages (`cannot find package`, `no required module provides package`, `cannot find module providing package`, missing `go.sum` entries, packages not in `std`/`GOROOT`, and missing `go.mod`) as `go-module` dependency findings at the importing `.go` location when present, without duplicating them as `go-build` or generic `[setup failed]` summaries (#98).
- Add compact Node, Python, Docker and TypeScript sample buttons to the workbench: one click loads a sanitized log into the input box and analyzes it locally (#104).
- Add `analyze --exit-on-error`, an alias of `--fail-on-findings`, to exit with status 1 when at least one failure signature matched and 0 for a clean log.

- Group repeated TypeScript diagnostics of one code in one file into a single finding that keeps the first file and line, the total count and up to three sample locations, so long `tsc --noEmit` output stays short (#97).
- Report refused (`ECONNREFUSED`) and timed-out (`ETIMEDOUT`) connections as network findings with their own hints, and add `UNABLE_TO_VERIFY_LEAF_SIGNATURE` to the TLS finding, which already covered `SELF_SIGNED_CERT_IN_CHAIN`. `ENOTFOUND` stays a DNS finding, and a refused PostgreSQL connection stays a database finding.

- Report Python `IndentationError` at the traceback file and line and pip's `error: externally-managed-environment` (PEP 668) with virtual environment or pipx guidance (#96).
- Report Rust panics again for Rust 1.91 and later, which print the thread ID in the panic line. Also report failed build scripts, at the line where `build.rs` panicked, linker errors, dependencies that do not resolve, a missing or outdated `Cargo.lock` with `--locked`, and invalid `Cargo.toml` files at their line (#74).
- The workbench analyzer names the TypeScript error code in each finding and groups repeated diagnostics of the same code in one file, keeping the first location and up to three evidence lines (#69).
- Report Go data races (`WARNING: DATA RACE`) at the first line of the access outside the standard library, grouped by that line. A test that failed only because of the race is no longer located in Go's own `testing.go` (#73).
- The Workbench log box accepts a dropped `.log`, `.txt` or text file, read with the same UTF-8 and 2 MiB checks as Upload, and highlights while a file is dragged over it (#15).
- Add `analyze --format junit` to export grouped findings as dependency-free JUnit XML with escaped attributes, stripped control characters and redacted failure details (#33).
- Report Node.js crashes: uncaught errors, syntax errors, `ERR_REQUIRE_ESM` and unhandled promise rejections, at the first application line of the stack. A missing module is now linked to its `require()` call, and an error code that Node.js prints again below the message is counted once (#67).
- Report each Jest (`● suite › test`) and Vitest (` FAIL  file > test`) failure, and each test file that failed to run, at the first application frame of its block. Jest's `Summary of all failing tests` repeat is not counted again, and the generic test finding is not added for lines these findings cover (#24).
- Report Maven, javac and Kotlin compiler errors at their file and line without counting Maven's `Failed to execute goal` repeat, group Gradle and Maven dependency resolution failures, and use Gradle's `FAILURE` or Maven's `BUILD FAILURE` as a lead only when nothing more specific matched (#25).
- Report Helm template errors from `helm template`, `install`, `upgrade` and `lint` at the template file and line, and Kubernetes manifest validation and YAML errors from `kubectl` and `helm lint`, located only where the line belongs to the reported file (#31).
- Extract and group Terraform (`plan` / `apply` / `validate`) box-drawing and plain `Error:` diagnostic blocks by `.tf` file and line without leaking block details (#27).
- Report Rust compiler errors at rustc's `-->` location, including `--error-format=short`, with the error code or denied Clippy lint in the title and an `--explain` step, and Rust panics at the reported file and line. Duplicates at one location are grouped (#9).
- Report C# compiler errors (`File.cs(line,col): error CSxxxx`) with the code in the title, without counting MSBuild's `Build FAILED.` summary twice, and `dotnet test` failures at the first stack frame with a source location (#26).
- TypeScript findings name the tsc code, for example `TypeScript error TS2322`, and lead with a hint for common codes (TS2307, TS2304, TS2552, TS2322, TS2345, TS2339, TS2531, TS2532, TS18047, TS18048, TS7006). A TS2307 line is no longer also reported as `js-module` (#8).
- Recognize unresolved imports from Vite (`[vite]: Rollup failed to resolve import`) and esbuild (`✘ [ERROR] Could not resolve`) as `js-module`, locate them and webpack's `Module not found` at esbuild's location line or webpack's `ERROR in` header, and report other esbuild errors, including Vite's esbuild transform, as `esbuild-error`. Columns are 1-based, and Vite's repeat after `error during build:` is not counted again (#28).
- Report Python `KeyError`, `SyntaxError` and every `ImportError` that ends a traceback, including each exception of a chain, and locate them, `ModuleNotFoundError` and `AssertionError` at the deepest project frame instead of a frame in site-packages or the standard library. The `FAILED (failures=N)` line of unittest is not counted again (#71).
- Report each pytest failure from the short test summary, located at the last traceback frame of its FAILURES section (default and `--tb=short`), without duplicating it as a generic test failure (#11).
- Add `analyze --output <file>` to write the report as UTF-8 to a file, creating missing parent directories, instead of relying on shell redirection. It refuses links, hard-linked files, the input log and, in the Action, paths outside `GITHUB_WORKSPACE` (#14).

## 0.1.0

- Group and compare omitted paths privately using the original logs. Distinct files at the same line remain separate.
- Add opt-in `--json-version 2` previews to `doctor` and `fix` with an append delta and the hash of the original file. Existing commands keep their snapshot format. Applying a preview verifies the exact allowed edit and original bytes.

- Restrict log, manifest and file handling. Keep ignore-file contents out of version 2 previews and append each Actions summary once.
- Remove raw evidence from reports. Root sanitizedLog is empty. Web and companion exports use report-local IDs, line references, a null generatedAt and a truncation indicator.
- Keep local workbench history, preferences and the session fallback in memory. Account cookies and explicit server sync remain separate.
- Pin Actions, isolate publication jobs and refresh existing web dependencies, including Vite and Zod.
