// Deterministic rules: evidence is observable; causes remain hypotheses.
export const MAX_BYTES = 2 * 1024 * 1024;
export function stripAnsi(value) {
  return String(value)
    // A truncated terminal title must not consume subsequent log lines.
    .replace(/\x1b\][^\r\n\x07\x1b]*(?:\x07|\x1b\\)?/g, '')
    .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b[@-Z\\-_]/g, '');
}
export function sanitize(value) {
  return stripAnsi(value)
    .replace(/(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s"'<>]+/gi, '[REDACTED_DATABASE_URL]')
    .replace(/\b(?:gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|AKIA[A-Z0-9]{16}|sk_(?:live|test)_[A-Za-z0-9]+)\b/g, '[REDACTED_TOKEN]')
    .replace(/((?:password|passwd|pwd|secret|token|api[_-]?key|authorization)[ \t]*(?:["'][ \t]*)?[:=][ \t]*)[^\r\n]+/gi, '$1[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer [REDACTED]')
    .replace(/-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|$)/g, '[REDACTED_PRIVATE_KEY]');
}
// Extra masking for reports exported with --redact. Unlike sanitize(), this
// also removes email addresses and API key formats that have no dedicated
// input rule. Rules are deterministic, offline regexes and keep the key name.
// Quoted values are masked before unquoted fallbacks, may contain escaped
// delimiters, and run to the line boundary when the closing delimiter is missing.
const quotedBody = quote => String.raw`(?:[^${quote}\\\r\n]|\\[^\r\n]|\\(?=\r?\n|$))*`;
const assignmentQuoted = (names, quote, placeholder) => [
  [new RegExp(String.raw`\b((?:${names})[ \t]*["']?[ \t]*[:=][ \t]*)${quote}${quotedBody(quote)}${quote}`, 'gi'),
    `$1${quote}[${placeholder}]${quote}`],
  [new RegExp(String.raw`\b((?:${names})[ \t]*["']?[ \t]*[:=][ \t]*)${quote}${quotedBody(quote)}(?=\r?\n|$)`, 'gi'),
    `$1${quote}[${placeholder}]`],
];
const argumentQuoted = (names, quote) => [
  [new RegExp(String.raw`(^|[^\w-])(--?(?:${names})(?:[ \t]+|[ \t]*=[ \t]*))${quote}${quotedBody(quote)}${quote}`, 'gi'),
    `$1$2${quote}[REDACTED]${quote}`],
  [new RegExp(String.raw`(^|[^\w-])(--?(?:${names})(?:[ \t]+|[ \t]*=[ \t]*))${quote}${quotedBody(quote)}(?=\r?\n|$)`, 'gi'),
    `$1$2${quote}[REDACTED]`],
];
const assignmentRules = (names, placeholder) => [
  ...assignmentQuoted(names, '"', placeholder),
  ...assignmentQuoted(names, "'", placeholder),
  [new RegExp(String.raw`\b((?:${names})[ \t]*["']?[ \t]*[:=][ \t]*)(?!["'])[^\s"',;]+`, 'gi'), `$1[${placeholder}]`],
];
const argumentRules = names => [
  ...argumentQuoted(names, '"'),
  ...argumentQuoted(names, "'"),
  [new RegExp(String.raw`(^|[^\w-])(--?(?:${names})(?:[ \t]+|[ \t]*=[ \t]*))(?!["'])[^\s"']+`, 'gi'), '$1$2[REDACTED]'],
];
const redactRules = [
  [/\b((?:authorization)[ \t]*["']?[ \t]*[:=][ \t]*["']?)[^\r\n]+/gi, '$1[REDACTED]'],
  [/\b(Bearer[ \t]+)[A-Za-z0-9._~+/=-]+/gi, '$1[REDACTED_TOKEN]'],
  // Leading boundaries allow separators such as '-' (and start of input);
  // trailing checks use the token alphabet so hyphen-ending keys still match.
  [/(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{7,}|github_pat_[A-Za-z0-9_]{16,})(?![A-Za-z0-9_])/g, '[REDACTED_API_KEY]'],
  [/(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g, '[REDACTED_API_KEY]'],
  [/(?<![A-Za-z0-9_])(?:(?:sk|rk)-(?:proj-|svcacct-|admin-|ant-)[A-Za-z0-9_-]{20,}|(?:sk|rk)-[A-Za-z0-9]{20,})(?![A-Za-z0-9_-])/g, '[REDACTED_API_KEY]'],
  [/(?<![A-Za-z0-9_])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}(?![A-Za-z0-9])/g, '[REDACTED_API_KEY]'],
  [/(?<![A-Za-z0-9_])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g, '[REDACTED_API_KEY]'],
  [/(?<![A-Za-z0-9_])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9-])/g, '[REDACTED_API_KEY]'],
  [/(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g, '[REDACTED_API_KEY]'],
  [/\b([a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)[^\s/@]+@/gi, '$1[REDACTED_PASSWORD]@'],
  ...assignmentRules('password|passwd|pwd', 'REDACTED_PASSWORD'),
  ...assignmentRules('api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret', 'REDACTED_API_KEY'),
  ...assignmentRules('secret|token', 'REDACTED'),
  ...argumentRules('password|passwd|pwd|token|api[-_]?key'),
  [/\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]'],
];
// Accepts a string or a report-like value; object keys are kept, string values are masked.
export function redact(value) {
  if (typeof value === 'string') {
    return redactRules.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), value);
  }
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, redact(item)]));
  }
  return value;
}
const rule = (id, pattern, title, cause, steps, category = 'environment') => ({id, pattern, title, cause, steps, category});
const compilerError = /^(.{1,512}\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx)):(\d{1,9}):(\d{1,9}): (?:fatal )?error: (.+)$/i;
const goTest = /^[ \t]*--- FAIL: ((?:Test|Example|Benchmark|Fuzz)(?![a-z])\S*)(?: \(\d+(?:\.\d+)?s\))?[ \t]*$/;
const goModuleMessage = /(?:cannot find package "[^"\r\n]+" in any of:$|no required module provides package [^\s;]+(?:; to add it:)?$|cannot find module providing package [^\s:]+(?:: \S|$)|missing go\.sum entry for module providing package \S+|package \S+ is not in (?:std|GOROOT) \([^)\r\n]+\)$)/;
const goModule = new RegExp(
  String.raw`^(?:((?:[A-Za-z]:)?[^\s:][^:\t]*\.go):([1-9]\d{0,8}):([1-9]\d{0,8}):[ \t]+)?${goModuleMessage.source}|^\timports \S+: cannot find package "[^"\r\n]+" in any of:$|^go: (?:go\.mod file not found in current directory or any parent directory|cannot find main module, but found )`
);
// pytest's short test summary names the test; its FAILURES section, under a
// "____ Class.test ____" header, prints each traceback frame as "file.py:N: ...".
const pytestFailed = /^FAILED\s+((?:[A-Za-z]:)?[^\s:][^:]*\.py)::(.+?)(?: - .*)?$/;
const pytestHeader = /^_{3,} (\S(?:.*\S)?) _{3,}$/;
const pytestFrame = /^((?:[A-Za-z]:)?[^\s:][^:]*\.py):([1-9]\d{0,8}): ?(?:in \S+|[A-Za-z_][\w.]*)?[ \t]*$/;
const pythonFrame = /File "([^"]+)", line (\d{1,9})\b/;
const goFrame = /^[ \t]+((?:[A-Za-z]:)?[^\s:][^:]*\.go):([1-9]\d{0,8})(?: \+0x[\da-f]+)?$/;
// The race detector prints two accesses, each with a "pkg.Func()" line and its source
// line, and then where the goroutines started. The test that raced only gets goRaceNote.
const goRaceAccess = /^(?:Write|Read|Previous write|Previous read) at 0x[\da-f]+ by (?:main goroutine|goroutine \d+)(?: \[[^\]]*\])?:$/;
const goRaceNote = /^[ \t]+testing\.go:\d{1,9}: race detected during execution of test$/;
const typescriptError = /error (TS\d{1,5}):/;
// Jest prints a "● suite › test" block per failure; Vitest prints " FAIL  file > suite > test"
// or, for a file that failed to load, " FAIL  file [ file ]".
const jsTestFailure = /^\s{1,8}● (?!Console$)\S|^ ?FAIL {1,2}\S+(?: > .*\S| \[ .*\S \])$/;
const jsTestEnd = /^\s{1,8}● |^(?:FAIL|PASS)\s|^ ?FAIL {1,2}\S|^Test Suites:|^ Test Files |^\s*⎯{3,}|^Summary of all failing tests$/;
const jestFrame = /^\s+at (?:.*? \()?((?:[A-Za-z]:)?[^\s():]+):([1-9]\d{0,8}):(\d{1,9})\)?$/;
const vitestFrame = /^\s*❯ (?:\S+ )?((?:[A-Za-z]:)?[^\s:]+):([1-9]\d{0,8}):(\d{1,9})$/;
// Maven prints "[ERROR] /path/File.java:[line,col] message" ("/C:/..." on Windows),
// javac under Gradle "File.java:line: error: message", and Kotlin
// "e: file:///path/File.kt:line:col message" or, before 2.0, "e: /path/File.kt: (line, col): message".
const mavenError = /^\[ERROR\] (?:\/(?=[A-Za-z]:))?((?:[A-Za-z]:)?[^\s:[][^:[]*\.(?:java|kt|scala|groovy)):\[([1-9]\d{0,8}),(\d{1,9})\] \S/;
const javacError = /^((?:[A-Za-z]:)?[^\s:][^:]*\.java):([1-9]\d{0,8}): error: \S/;
const kotlinError = /^e: (?:file:\/\/(?:\/(?=[A-Za-z]:))?)?((?:[A-Za-z]:)?[^\s:][^:]*\.kts?)(?::([1-9]\d{0,8}):(\d{1,9}) |: \(([1-9]\d{0,8}), (\d{1,9})\): )\S/;
const jvmCompilerError = new RegExp([mavenError, javacError, kotlinError].map(r => r.source).join('|'));
const jvmDependency = /^\s*> Could not (?:find|resolve) [\w.-]+:[\w.-]+(?::[\w.+\[\](),-]+)?\.?$|^\[ERROR\] Failed to execute goal on project \S+: Could not resolve dependencies for project /;
const jvmBuildFailed = /^FAILURE: Build failed with an exception\.$|^\[(?:INFO|ERROR)\] BUILD FAILURE$/;
// helm template, install and lint report Go template errors as
// "template: chart/templates/file.yaml:line:col: executing ...".
const helmTemplate = /^(?:Error: (?:[A-Z ]+ FAILED: )?|\[ERROR\] \S+: )template: ([^\s:]+\.(?:ya?ml|tpl|txt|json)):([1-9]\d{0,8}):(\d{1,9}): executing /;
// kubectl parses a manifest file directly, so its YAML line belongs to that file.
const kubectlParse = /^error: error parsing ([^\s:]+\.ya?ml): error converting YAML to JSON: yaml: line ([1-9]\d{0,8}):/;
const kubernetesManifest = new RegExp([
  kubectlParse.source,
  String.raw`^error: error validating "[^"\n]*": error validating data: `,
  String.raw`^Error from server \(BadRequest\): .*\bstrict decoding error: unknown field `,
  String.raw`^\[ERROR\] [^\s:]+\.ya?ml: unable to parse YAML: `,
].join('|'));
// Terraform 0.15+ / OpenTofu prints box-drawing "│ Error:" blocks; older or
// stripped logs use plain "Error:" followed by "on <file>.tf line <N>".
const terraformError = /^[ \t]*(?:│[ \t]*)?Error:[ \t]+\S/;
const terraformBoxError = /^[ \t]*│[ \t]*Error:[ \t]+\S/;
const terraformLocation = /^[ \t]*│?[ \t]+on[ \t]+((?:[A-Za-z]:)?[^\s,][^,\r\n]*?\.(?:tf|tf\.json|tfvars(?:\.json)?))[ \t]+line[ \t]+([1-9]\d{0,8})(?:,[ \t]+in[ \t]+.*|:[ \t]*|[ \t]*)$/;
// rustc prints "error[E0308]: ..." and then " --> file.rs:line:col" on the next
// line; --error-format=short puts the location before the header instead.
const rustError = /^error(?:\[(E\d{4})\])?: \S|^((?:[A-Za-z]:)?[^\s:][^:]*\.rs):([1-9]\d{0,8}):([1-9]\d{0,8}): error(?:\[(E\d{4})\])?: \S/;
const rustArrow = /^ *--> ((?:[A-Za-z]:)?[^\s:][^:]*\.rs):([1-9]\d{0,8}):([1-9]\d{0,8})$/;
// Rust 1.73+ ends the line with the location; older versions quote the message first.
// Rust 1.91+ prints the thread ID after the name: "thread 'main' (4711) panicked at".
const rustPanic = /^thread '[^'\n]*'(?: \(\d{1,20}\))? panicked at (?:'.*', )?((?:[A-Za-z]:)?[^\s:'][^:']*\.rs):([1-9]\d{0,8}):([1-9]\d{0,8}):?$/;
// The linker and cargo itself fail without a Rust source location.
const rustLinker = /^error: (?:linking with `[^`]+` failed: |linker `[^`]+` not found$)/;
const cargoBuildScript = /^error: failed to run custom build command for `/;
const cargoDependency = /^error: (?:no matching package (?:named `[^`]+` )?found$|failed to select a version for (?:the requirement )?`|failed to get `[^`]+` as a dependency of package `)/;
// The wording changed between cargo versions; both are in use.
const cargoLock = /^error: (?:the lock file .+ needs to be updated but|cannot (?:create|update) the lock file .+ because) --(?:locked|frozen) was passed to prevent this$/;
// Newer versions point at the manifest like rustc does: "error: <message>", then
// " --> Cargo.toml:line:col". Older ones name the file first and the line below it.
const cargoManifest = /^error: failed to parse manifest at `([^`]+)`$|^error: \S/;
const cargoArrow = /^ *--> ((?:(?:[A-Za-z]:)?[^\s:][^:]*[\\/])?Cargo\.toml):([1-9]\d{0,8}):([1-9]\d{0,8})$/;
const tomlError = /^TOML parse error at line ([1-9]\d{0,8}), column ([1-9]\d{0,8})$/;
// MSBuild prints "File.cs(line,col): error CS1002: ...", optionally after a "1>"
// node prefix and before a "[project.csproj]" suffix.
const csharpError = /^\s*(?:\d{1,4}>)?((?:[A-Za-z]:)?[^\s:(][^:(]*\.cs)\(([1-9]\d{0,8}),([1-9]\d{0,8})(?:,\d{1,9},\d{1,9})?\): error (CS\d{4}): /;
// vstest prints "Failed Name [12 ms]", where a Theory name can contain spaces,
// then the stack trace with "in File.cs:line N" frames.
const dotnetResult = /^\s*(?:Passed|Failed|Skipped) \S.* \[(?:< ?)?\d[^\]\n]{0,30}\]$/;
const dotnetFailed = /^\s*Failed \S.* \[(?:< ?)?\d[^\]\n]{0,30}\]$/;
const dotnetFrame = /^\s*at .+ in ((?:[A-Za-z]:)?[^:\n]*\.cs):line ([1-9]\d{0,8})$/;
// "TypeError: message", "Error [ERR_X]: message" or a class that is named like an error.
const nodeError = /^((?:[A-Za-z_$][\w$]*)?(?:Error|Exception))(?: \[[\w.]+\])?(?:: |$)/;
// Node.js 14 and older only print a warning. Newer versions print the rejected error, or this name for other values.
const nodeRejection = new RegExp(String.raw`^(?:\(node:\d+\) )?\[?UnhandledPromiseRejection(?:Warning)?: |${nodeError.source}`);
// esbuild prints "✘ [ERROR] message" (X without Unicode), then an indented
// "file:line:col:" line; Vite's esbuild transform prints "file:line:col: ERROR: message".
const esbuildError = /^\s*(?:✘|X) \[ERROR\] (?!Could not resolve\b)\S|^((?:[A-Za-z]:)?[^\s:][^:\n]*\.(?:[cm]?[jt]sx?|vue|svelte|css|scss|sass|less)):([1-9]\d{0,8}):(\d{1,9}): ERROR: \S/;
const esbuildLocation = /^\s+((?:[A-Za-z]:)?[^\s:][^:\n]*):([1-9]\d{0,8}):(\d{1,9}):$/;
// webpack names the module and its position above "Module not found".
const webpackHeader = /^ERROR in (\S+) ([1-9]\d{0,8}):(\d{1,9})(?:-\d{1,9})?$/;
export const rules = [
  rule('npm-peer', /\bERESOLVE\b|unable to resolve dependency tree/i, 'Dependency versions conflict', 'The package manager could not satisfy the dependency graph. Inspect peer ranges before changing versions.', ['npm --version', 'npm ls --all', 'git diff -- package.json package-lock.json'], 'dependencies'),
  rule('pnpm-lock', /\bERR_PNPM_OUTDATED_LOCKFILE\b/, 'pnpm lockfile is out of date', 'A frozen install requires pnpm-lock.yaml to match the workspace manifests.', ['pnpm --version', 'git diff -- package.json pnpm-lock.yaml'], 'dependencies'),
  rule('yarn-lock', /\bYN0028:\s*(?:│\s*)?The lockfile would have been modified\b/i, 'Yarn would modify the lockfile', 'An immutable install would change yarn.lock. Check the Yarn version and manifest changes.', ['yarn --version', 'git diff -- package.json yarn.lock'], 'dependencies'),
  rule('npm-lock', /npm ci.{0,512}(?:lock|sync)|package\.json and package-lock\.json.{0,512}sync|EUSAGE.{0,512}npm ci/i, 'Lockfile and manifest disagree', 'npm ci requires a synchronized package-lock.json.', ['Run npm install with the project Node/npm versions, review both manifest and lockfile diffs, then npm ci.'], 'dependencies'),
  rule('npm-script', /Missing script:/i, 'Requested npm script is absent', 'The requested script is not defined in this package.', ['npm run', 'Check the working directory and define or select the intended script.'], 'dependencies'),
  rule('js-module', /Cannot find module|ERR_MODULE_NOT_FOUND|Module not found.{0,512}(?:resolve|find)|\[vite\]: Rollup failed to resolve import\b|^\s*(?:✘|X) \[ERROR\] Could not resolve\b/i, 'Module cannot be resolved', 'A dependency, path, filename case or build output may be missing.', ['Check the exact import and filename case.', 'Restore dependencies using the committed lockfile and correct package manager.'], 'dependencies'),
  rule('python-module', /ModuleNotFoundError: No module named/i, 'Python module is unavailable', 'The active interpreter cannot import this module. Import names can differ from distribution names.', ['python -m pip --version', 'Activate the project virtual environment, then install its declared requirements.'], 'dependencies'),
  rule('python-import', /ImportError: cannot import name|^ImportError(?::|$)/i, 'Python import is incompatible', 'Possible circular import, renamed symbol or incompatible installed version.', ['Inspect the importing file and installed version.', 'Compare declared requirements with the environment.'], 'dependencies'),
  rule('typescript', typescriptError, 'TypeScript compilation failed', 'The compiler diagnostic identifies the constraint that failed.', ['npx tsc --noEmit', 'Use the diagnostic and source location to update the type or implementation; rerun tests.'], 'build'),
  rule('port', /EADDRINUSE|address already in use/i, 'Port is already occupied', 'Another process is listening on the requested address.', ['Find the port owner using your OS process tools.', 'Stop the known process or choose an unused port; do not kill arbitrary processes.']),
  rule('disk', /ENOSPC|no space left on device/i, 'Disk space or watcher limit exhausted', 'ENOSPC can mean disk capacity, inodes, or a file watcher quota.', ['df -h', 'df -i', 'Check watcher limits and generated files before deleting anything.']),
  rule('memory', /heap out of memory|JavaScript heap out of memory|OOMKilled|out of memory|exit code:?\s*137/i, 'Process exceeded available memory', 'Memory pressure or an OOM kill may have terminated the process.', ['Inspect runner/container memory limits and peak usage.', 'Reduce build concurrency before increasing the memory limit.']),
  rule('permission', /EACCES|permission denied/i, 'Access was denied', 'The process lacks access to a path or socket.', ['Check the reported path, owner and current user.', 'Fix the specific permission; avoid sudo installs and chmod 777.']),
  rule('docker', /Cannot connect to the Docker daemon|docker daemon is not running/i, 'Docker daemon is unavailable', 'Docker is stopped or the configured context/socket is wrong.', ['docker context show', 'docker info', 'Start Docker and check the selected context.'], 'containers'),
  rule('docker-platform', /no matching manifest for|exec format error/i, 'Container architecture mismatch', 'The image or executable may target another OS/CPU.', ['docker version', 'Inspect image architecture and build for the target platform.'], 'containers'),
  rule('docker-build', /\bERROR\s+\[[^\]\r\n]{1,120}\]\s+(?:RUN|COPY|ADD)\b|executor failed running\b|process\s+"[^"\r\n]{1,512}"\s+did not complete successfully:\s+exit code:\s*[1-9]\d*|The command '.{1,512}' returned a non-zero code:\s*[1-9]\d*|^(?:#\d+\s+)?(?:ERROR:\s*)?failed to solve(?: with frontend [^:\r\n]{1,120})?:\s+\S|^COPY failed:\s+(?:file not found|.+(?:no such file or directory|file does not exist))|^#\d+\s+ERROR:\s+.*no space left on device/i, 'Docker build stage failed', 'Docker reported a failed build step or solve. Review the failing instruction and preceding output; a non-zero exit alone does not establish its cause.', ['docker build --progress=plain --target <stage> .', 'Review the failing Dockerfile stage, base image tools, and preceding build output before rebuilding.'], 'containers'),
  rule('db-auth', /password authentication failed|SQLSTATE\W*28P01|Access denied for user\b/i, 'Database authentication failed', 'The server rejected the database identity. MySQL also checks the client host.', ['Check server-side secret configuration, username and allowed client host.', 'Never put database credentials in browser code or logs.'], 'database'),
  rule('db-migration', /relation .{1,512} does not exist|SQLSTATE\W*42P01|P3009|P3018/i, 'Schema or migration state mismatch', 'The connected database may lack a required relation or have a failed migration.', ['Check the target database and migration status.', 'Back up data and review pending migrations before applying them.'], 'database'),
  rule('db-connect', /\bECONNREFUSED\b.{0,512}?(?:[:\s])(?:5432|3306)\b|could not connect to server|remaining connection slots|too many clients/i, 'Database connection unavailable', 'Check database reachability, firewall, pool limits and server state.', ['Verify the server and TLS settings from the backend host.', 'Inspect pool usage and network rules without opening public access.'], 'database'),
  rule('db-unique', /\bduplicate key value violates unique constraint\b/i, 'Database unique constraint violation', 'The database rejected a duplicate value for a unique constraint.', ['Inspect the reported constraint and the values being written.', 'Review insert/update logic and idempotency; preserve the unique constraint.'], 'database'),
  rule('db-deadlock', /\bdeadlock detected\b/i, 'Database transaction deadlock', 'Transactions may hold locks that prevent each other from proceeding.', ['Inspect the involved transaction statements and lock ordering.', 'Keep transactions short and use a consistent lock acquisition order.'], 'database'),
  rule('db-locked', /\bSQLITE_BUSY\b|\bdatabase (?:table )?is locked\b/i, 'Database is locked', 'Another connection holds the write lock; SQLite and some servers allow one writer at a time.', ['Find the long-running write transaction in the backend.', 'Shorten transactions, enable WAL mode and set a busy timeout instead of retrying immediately.'], 'database'),
  rule('dns', /\bENOTFOUND\b|\bEAI_AGAIN\b|Could not resolve host/i, 'DNS lookup failed', 'The host is invalid or the resolver/network is unavailable.', ['Verify the hostname and DNS from the same runner.', 'Retry only after checking transient network status.'], 'network'),
  rule('tls', /\b(?:CERT_HAS_EXPIRED|SELF_SIGNED_CERT_IN_CHAIN|SELF_SIGNED_CERT|UNABLE_TO_VERIFY_LEAF_SIGNATURE)\b|unable to verify the first certificate/i, 'TLS certificate verification failed', 'The certificate chain, system time or trusted CA configuration is incorrect. A self-signed or internal CA certificate is not in the trust store.', ['Check certificate expiry, the chain and the system clock.', 'Install the correct trusted CA instead of disabling verification.'], 'network'),
  rule('net-connect', /\bECONNREFUSED\b/i, 'Network connection refused', 'The peer rejected the TCP connection: nothing is listening on that host and port, or a firewall answered for it.', ['Confirm the service is listening on the expected interface and port from the same host.', 'curl -v <url> and check the host, port and proxy settings used by the client.'], 'network'),
  rule('net-timeout', /\bETIMEDOUT\b/i, 'Network connection timed out', 'The peer did not answer before the client deadline, so a firewall, proxy, unresolvable route or a stalled service may be blocking the request.', ['Check egress rules, proxy settings and the target service health from the same host.', 'Retry once, then raise the client timeout only after the network path is confirmed.'], 'network'),
  rule('git-conflict', /CONFLICT \(|Merge conflict in|^<{7} /, 'Unresolved merge conflict', 'Git could not reconcile overlapping changes.', ['git status', 'Resolve conflict markers, review the combined behavior and rerun tests.'], 'git'),
  rule('pytest-failure', pytestFailed, 'pytest test failed', 'pytest reported a failing test. The linked line is the last traceback frame, where the test stopped; it is not necessarily the root cause.', ['Rerun only the failing test with -vv, for example pytest path/to/test_file.py::test_name -vv.', 'Inspect the values at the linked line and recent changes to the code under test.'], 'tests'),
  rule('test-failure', /^(?:FAIL\s|FAILED\s|AssertionError\b)|\bTests:\s+\d+ failed/, 'Test assertion failed', 'Expected and actual behavior differ; a failing test alone does not establish the root cause.', ['Run the reported test in isolation.', 'Inspect the assertion diff and recent code changes.'], 'tests'),
  rule('cpp-compiler', compilerError, 'C/C++ compilation failed', 'The compiler rejected a source file or included header.', ['Check the first diagnostic at the indicated location.', 'For missing headers, verify the include paths and build dependencies.'], 'build'),
  rule('go-module', goModule, 'Go module or package not found', 'Go could not resolve an imported package or module from go.mod, go.sum or the configured module cache.', ['Run go mod tidy or go get <package> and review changes to go.mod and go.sum.', 'Check the import path and go env GOPROXY / GOPRIVATE if the module is private.'], 'dependencies'),
  rule('go-build', /^((?:[A-Za-z]:)?[^\s:][^:\t]*\.go):([1-9]\d{0,8}):([1-9]\d{0,8}):[ \t]+(?!(?:warning|note|info):)\S/, 'Go build diagnostic', 'Later compiler errors can follow from the first diagnostic.', ['Check the names and types at the reported file, line and column against their declarations.', 'go build <package>'], 'build'),
  rule('go-test', goTest, 'Go test failed', 'Go reported a failing test or subtest.', ['Review the assertion and the test input at the reported line.', 'go test -run <TestName> -v <package>'], 'tests'),
  rule('go-panic', /^panic: \S/, 'Go panic', 'A panic interrupted the running goroutine.', ['Inspect the first application frame and the values passed to that call.', 'Reproduce the panic locally with the same input and Go version.'], 'runtime'),
  rule('go-race', /^WARNING: DATA RACE$/, 'Go data race', 'Two goroutines used the same memory without synchronization, and at least one of them wrote to it. The linked line is one of the two accesses.', ['Compare both stacks in the report and guard the shared value with a mutex, a channel or sync/atomic.', 'go test -race -run <TestName> -count=10 <package>'], 'runtime'),
  rule('terraform', terraformError, 'Terraform command failed', 'Terraform reported a configuration, plan, apply or provider error. The linked line points to the reported .tf block when present.', ['terraform validate', 'Inspect the reported .tf file and line, then rerun terraform plan before applying changes.'], 'infrastructure'),
  rule('rust-compiler', rustError, 'Rust compilation failed', 'rustc rejected the code at the reported location. Later errors can follow from the first one.', ['cargo check', 'Fix the first error at the reported location, then rebuild.'], 'build'),
  rule('rust-panic', rustPanic, 'Rust panic', 'A Rust thread panicked at the reported location; under cargo test, the test running on that thread failed.', ['Rerun with RUST_BACKTRACE=1 to print the call stack, for example RUST_BACKTRACE=1 cargo test <test_name>.', 'Inspect the values used at the reported line.'], 'runtime'),
  rule('rust-linker', rustLinker, 'Rust linking failed', 'The code compiled, but the linker failed or is not installed. A native library or symbol may be missing.', ['Read the linker notes below the error for the missing library or symbol.', 'Check that the linker and the native libraries for the target are installed.'], 'build'),
  rule('cargo-build-script', cargoBuildScript, 'Cargo build script failed', 'The build script (build.rs) of a package stopped with an error. The linked line, if any, is where it panicked.', ['Read the --- stderr part of the error: it often names a missing tool or native library.', 'cargo build -vv -p <package>'], 'build'),
  rule('cargo-dependency', cargoDependency, 'Cargo dependency could not be resolved', 'No available version of a package satisfies the manifests, or its source could not be loaded.', ['Check the name, version and features of the package that the error names.', 'cargo tree -i <package>', 'git diff -- Cargo.toml Cargo.lock'], 'dependencies'),
  rule('cargo-lock', cargoLock, 'Cargo.lock is missing or out of date', '--locked and --frozen require a Cargo.lock that matches every Cargo.toml.', ['Run cargo check without --locked, then review and commit the Cargo.lock change.', 'cargo --version'], 'dependencies'),
  rule('cargo-manifest', cargoManifest, 'Cargo manifest is invalid', 'cargo could not read a Cargo.toml.', ['Fix the manifest at the reported line.', 'cargo metadata --no-deps --format-version 1'], 'build'),
  rule('dotnet-compiler', csharpError, 'C# compilation failed', 'The C# compiler rejected the code at the reported location. Later errors can follow from the first one.', ['dotnet build', 'Fix the first error at the reported location, then rebuild.'], 'build'),
  rule('dotnet-test', dotnetFailed, '.NET test failed', 'dotnet test reported a failing test. The linked line is the first stack frame with a source location, where the test stopped; it is not necessarily the root cause.', ['Rerun only the failing test, for example dotnet test --filter "FullyQualifiedName~<TestName>".', 'Inspect the values at the linked line and recent changes to the code under test.'], 'tests'),
  rule('esbuild-error', esbuildError, 'esbuild build error', 'esbuild, run directly or by Vite, rejected the source at the reported location.', ['Fix the syntax or unsupported construct at the reported location.', 'Rebuild with the same bundler version and target settings.'], 'build'),
  rule('js-test-failure', jsTestFailure, 'JavaScript test failed', 'Jest or Vitest reported a failing test. The linked line is the first application frame of the failure, where it stopped; it is not necessarily the root cause.', ['Rerun only the failing test file and inspect the assertion at the linked line.', 'Compare the linked code with recent changes to the code under test.'], 'tests'),
  rule('jvm-compiler', jvmCompilerError, 'Java compilation failed', 'javac or kotlinc rejected the code at the reported location. Later errors can follow from the first one.', ['Fix the first error at the reported location, then rebuild.', 'Rebuild with the same JDK and build tool version the CI uses.'], 'build'),
  rule('jvm-dependency', jvmDependency, 'Java dependency could not be resolved', 'Gradle or Maven could not find or download a declared dependency.', ['Check the coordinates and version in the build file, and that the repository that hosts the artifact is configured and reachable.', 'Rerun with --refresh-dependencies (Gradle) or -U (Maven) only after checking the coordinates.'], 'dependencies'),
  rule('jvm-build-failed', jvmBuildFailed, 'Java build failed', 'The build tool reported a failure without a compiler or dependency error that DevRescue recognizes.', ['Read the "What went wrong" section (Gradle) or the first [ERROR] lines (Maven) above this line.', 'Rerun with --stacktrace (Gradle) or -e (Maven) to see the full cause.'], 'build'),
  rule('helm-template', helmTemplate, 'Helm template failed to render', 'A Helm template could not be rendered at the reported location, often because a value it reads is missing or has another type.', ['helm template <chart> --debug', 'Check the value the template reads at the reported line; set it in values.yaml, or guard it with default or required.'], 'infrastructure'),
  rule('kubernetes-manifest', kubernetesManifest, 'Kubernetes manifest is invalid', 'kubectl or Helm rejected a manifest that does not parse as YAML or does not match the API schema.', ['kubectl apply --dry-run=server -f <manifest>', 'Compare the reported field with the API schema, for example kubectl explain deployment.spec.template.spec.containers.'], 'infrastructure'),
  rule('python-key', /^KeyError(?::|$)/, 'Python key lookup failed', 'A lookup used a key that the mapping does not have. The linked line is the last project frame of the traceback.', ['Inspect the mapping at the linked line and where its keys are set.', 'For os.environ, check that the variable is set where the command runs.'], 'runtime'),
  rule('python-syntax', /^(?:E +)?SyntaxError(?::|$)/, 'Python syntax error', 'The interpreter could not parse the code. The mistake can be just before the linked line, or the syntax may need a newer Python version.', ['python --version', 'python -m py_compile path/to/file.py'], 'build'),
  rule('python-indentation', /^(?:E +)?IndentationError(?::|$)/, 'Python indentation error', 'The interpreter could not parse the code because a block has inconsistent indentation. The linked line is where the parser reported it, which can be just after the actual mistake.', ['python --version', 'python -m py_compile path/to/file.py'], 'build'),
  rule('pip-externally-managed', /^error: externally-managed-environment[ \t]*$/, 'Python environment is externally managed', 'pip refused to install into a Python installation managed by the system package manager (PEP 668).', ['Create and use a virtual environment, for example python -m venv .venv, then install into it.', 'For standalone CLI tools, install with pipx instead.'], 'dependencies'),
  rule('node-require-esm', /\bError \[ERR_REQUIRE_(?:ESM|ASYNC_MODULE)\]: |^\s+code: 'ERR_REQUIRE_(?:ESM|ASYNC_MODULE)',?$/, 'ES module loaded with require()', 'CommonJS code called require() on an ES module that this Node.js version cannot load that way. Modules with top-level await always need import().', ['Use await import() at the reported line, or convert the calling file to an ES module.', 'node --version', 'Node.js 20.19, 22.12 and later can require most ES modules; compare the version in CI with the local one.'], 'runtime'),
  // Last, so that a more specific rule can explain the same line.
  rule('node-unhandled-rejection', nodeRejection, 'Promise rejected without a handler', 'An async function threw, or a promise was rejected, and no code handled it. Node.js 15 and later stop the process.', ['Await the promise inside try/catch, or add .catch() to it, starting at the reported line when present.', 'node --trace-uncaught <script>'], 'runtime'),
  rule('node-exception', nodeError, 'Node.js stopped on an uncaught error', 'No code caught the error, so the process ended. The linked line is the first one of the stack outside node_modules when present.', ['Inspect the values used at the reported line.', 'Reproduce the error locally with the same input and Node.js version.'], 'runtime'),
];
const omittedPath = '[path omitted]';
const privateKeys = new WeakMap();
function exportPath(name) {
  return name.length <= 240 && /^[a-zA-Z0-9_./@ +\\-]+$/.test(name) &&
    !name.split(/[\\/]/).includes('..') && name === sanitize(name) ? name : omittedPath;
}
function findingKey({id, location, title}) {
  const parts = [id, location?.file, location?.line];
  if (id === 'typescript' || id === 'node-exception') parts.push(title);
  return JSON.stringify(parts);
}
// tsc repeats the same code at many lines of one file. Those diagnostics are
// one finding: the first location, a count and up to three sample locations.
const MAX_TYPESCRIPT_SAMPLES = 3;
function typescriptKey(code, file) {
  return JSON.stringify(['typescript', code, file]);
}
function addTypescriptSample(finding, location) {
  if (finding.sampleLocations.length >= MAX_TYPESCRIPT_SAMPLES) return;
  const {file, line, column} = location;
  if (finding.sampleLocations.some(at => at.file === file && at.line === line && at.column === column)) return;
  finding.sampleLocations.push({file, line, column});
}
function exportFinding([key, finding]) {
  // Keep comparison identity out of JSON, Markdown and the public finding object.
  const loc = finding.location;
  const result = {...finding, location: loc && {...loc, file: exportPath(loc.file)}};
  if (result.sampleLocations)
    result.sampleLocations = result.sampleLocations.map(at => ({...at, file: exportPath(at.file)}));
  if (result.location?.file === omittedPath || result.id === 'cpp-compiler') privateKeys.set(result, key);
  return result;
}
function comparisonKey(finding) {
  if (privateKeys.has(finding)) return privateKeys.get(finding);
  if (finding.location?.file !== omittedPath) return findingKey(finding);
  const key = privateKeys.get(finding);
  if (!key) throw new Error('Compare the original logs to distinguish omitted paths.');
  return key;
}
function dockerBuildDetails(line, base) {
  if (/no space left on device/i.test(line)) {
    return {
      title: 'Docker build storage exhausted',
      cause: 'The build failed while writing data. Docker storage, the build cache, filesystem space or inodes may be exhausted.',
      steps: ['Inspect Docker storage with docker system df and check available disk space and inodes on the builder.', 'Review what is consuming space before deleting or pruning anything.'],
    };
  }
  if (/^COPY failed:.*(?:file not found|no such file or directory|file does not exist)|failed to (?:calculate checksum|compute cache key).*?(?:not found|no such file or directory)/i.test(line)) {
    return {
      title: 'Docker build source missing',
      cause: 'Docker could not find an input referenced by its build context or COPY instruction.',
      steps: ['Verify the selected build context, COPY source path and filename case.', 'Check whether .dockerignore excludes the required file; review the reported instruction before rebuilding.'],
    };
  }
  if (/(?:exit|non-zero) code:?\s*127\b/i.test(line)) {
    return {
      title: 'Docker build command not found (exit 127)',
      cause: 'A Dockerfile RUN step exited with code 127 because a required binary or shell tool is missing or not on PATH in the stage base image.',
      steps: [
        'docker build --progress=plain --target <stage> .',
        'Inspect the stage FROM base image and PATH; install the missing tool in that stage or use a builder image that includes it.',
      ],
    };
  }
  if (/(?:exit|non-zero) code:?\s*137\b/i.test(line)) {
    return {
      title: 'Docker build stage killed (exit 137)',
      cause: 'A Dockerfile stage exited with code 137 (SIGKILL). Memory pressure is a common possibility, but a manual kill or other runner termination may also explain it.',
      steps: [
        'docker build --progress=plain --target <stage> .',
        'Inspect Docker daemon or CI runner memory limits and reduce parallel compiler/bundler jobs before raising memory.',
      ],
    };
  }
  if (/(?:exit|non-zero) code:?\s*1\b/i.test(line)) {
    return {
      title: 'Docker build stage exited with code 1',
      cause: 'A Dockerfile RUN command returned exit code 1; inspect the preceding compiler, linter, or package-manager error inside that stage.',
      steps: [
        'docker build --progress=plain --target <stage> .',
        'Review the failing stage command and lockfile/source inputs locally before rebuilding.',
      ],
    };
  }
  return {title: base.title, cause: base.cause, steps: base.steps};
}
// Hints for frequent tsc codes. Other codes keep the rule's generic steps.
const typescriptHints = new Map([
  ['TS2307', 'Check the import path and filename case, install the package, or add its @types package.'],
  ['TS2304 TS2552', 'Import or declare the name, or add its library to compilerOptions.lib or types.'],
  ['TS2322 TS2345', 'Compare the value with the declared type at the reported location, then change the value or the declaration, or add a type check.'],
  ['TS2339', 'Check the property name and the declared type of the object; narrow a union type before reading the property.'],
  ['TS2531 TS2532 TS18047 TS18048', 'Handle null or undefined before use, for example with a check or optional chaining.'],
  ['TS7006', 'Annotate the parameter type.'],
].flatMap(([codes, hint]) => codes.split(' ').map((code) => [code, hint])));
function typescriptDetails(line, base) {
  const code = typescriptError.exec(line)[1];
  const hint = typescriptHints.get(code);
  return {title: `TypeScript error ${code}`, cause: base.cause, steps: hint ? [hint, ...base.steps] : base.steps};
}
// esbuild's location line follows the header, sometimes after a blank line.
// Its columns are 0-based; findings use 1-based columns like the compilers.
function esbuildFrame(lines, i) {
  for (let j = i + 1; j <= i + 2 && j < lines.length; j++) {
    const at = esbuildLocation.exec(lines[j]);
    if (at) return {file: at[1], line: Number(at[2]), column: Number(at[3]) + 1};
    if (lines[j].trim()) break;
  }
  return null;
}
// The first application frame of the block: skip node_modules and Node internals.
function jsTestLocation(lines, i, vitest) {
  for (let j = i + 1; j < lines.length && j <= i + 200 && !jsTestEnd.test(lines[j]); j++) {
    const frame = /:\d{1,9}:\d{1,9}\)?$/.test(lines[j]) && (vitest ? vitestFrame : jestFrame).exec(lines[j]);
    if (frame && !/(?:^|[\\/])node_modules[\\/]|^node:|^internal[\\/]/.test(frame[1]))
      return {file: frame[1], line: Number(frame[2]), column: Number(frame[3])};
  }
  return null;
}
function jsTestDetails(line, vitest, base) {
  const tool = vitest ? 'Vitest' : 'Jest';
  const suite = vitest ? / \[ .*\S \]$/.test(line) : /● Test suite failed to run$/.test(line);
  return {
    title: suite ? `${tool} test file failed to run` : `${tool} test failed`,
    cause: base.cause,
    steps: [vitest ? 'npx vitest run <test file> -t "<test name>"' : 'npx jest <test file> -t "<test name>"', ...base.steps],
  };
}
// Jest prints a FAIL line per file before its "●" blocks.
function jestFileHasBlocks(lines, i) {
  for (let j = i + 1; j < lines.length && j <= i + 400; j++) {
    if (/^\s{1,8}● (?!Console$)\S/.test(lines[j])) return true;
    if (/^(?:FAIL|PASS)\s|^Test Suites:/.test(lines[j])) return false;
  }
  return false;
}
// Installed packages, the standard library and frames without a source file,
// such as "<frozen importlib._bootstrap>", are not project code.
function isPythonLibrary(file) {
  if (file.startsWith('<')) return true;
  const dirs = file.split(/[\\/]/).slice(0, -1);
  if (dirs.some((dir, i) => /^(?:site|dist)-packages$/.test(dir) ||
      (/^lib(?:64)?$/.test(dir) && /^python\d[\d.]*t?$/.test(dirs[i+1])))) return true;
  // Windows keeps the standard library in C:\...\Python312\Lib.
  const python = /^[A-Za-z]:$/.test(dirs[0]) ? dirs.findIndex(dir => /^Python[\d.]*$/.test(dir)) : -1;
  return python !== -1 && dirs.includes('Lib', python);
}
function pythonImportDetails(line, base) {
  if (/cannot import name/i.test(line)) return base;
  return {
    title: 'Python import failed',
    cause: 'The module was found, but loading it failed, for example on a relative import outside a package or a missing shared library.',
    steps: ['Run the code as a module from the project root, for example python -m package.module, if it uses relative imports.', ...base.steps],
  };
}
function goTestLocation(line) {
  if (goRaceNote.test(line)) return null;
  const m = /^[ \t]+((?:[A-Za-z]:)?[^\s:][^:\t]*\.go):([1-9]\d{0,8}):(?:\s|$)/.exec(line);
  return m && {file: m[1], line: Number(m[2])};
}

// An ordinary "panic:" message needs Go stack context. A runtime error is
// recognizable even in a truncated log, but may have no usable source frame.
function goPanicLocation(lines, i) {
  let row = i + 1;
  // A panic during deferred cleanup can add another header to the same dump.
  while (lines[row]?.startsWith('\tpanic: ')) row++;
  if (lines[row]?.startsWith('[signal ')) row++;
  if (lines[row] === '') row++;
  if (!/^goroutine \d+ \[running(?:,[^\]]*)?\]:$/.test(lines[row]))
    return lines[i].startsWith('panic: runtime error:') ? null : undefined;
  // Go prints a function and its location on consecutive lines. Do not
  // follow "created by" or cross a blank line into a different goroutine.
  for (let n = row + 1; n < lines.length && lines[n].endsWith(')'); n += 2) {
    const frame = goFrame.exec(lines[n+1]);
    if (!frame) break;
    if (!/^(?:testing\.|runtime[./]|panic\()/.test(lines[n]))
      return {file: frame[1], line: Number(frame[2])};
  }
  return null;
}

// A frame of the standard library lies in "src/<import path>/", or in "<import path>/"
// with -trimpath. Its import path has no dot in the first element.
function goLibraryFrame(call, file) {
  const path = /^\s*((?:[^\s/]+\/)*[^\s/.]+)\./.exec(call)?.[1];
  if (!path || path === 'main' || path.split('/')[0].includes('.')) return false;
  const dir = file.replace(/\\/g, '/').split('/').slice(0, -1).join('/');
  return dir === path || dir.endsWith('/src/' + path);
}
// The first application frame of the reported access, or else of the previous one.
// Undefined when no access follows the header, so the line is only text.
function goRaceLocation(lines, i) {
  if (!goRaceAccess.test(lines[i+1])) return undefined;
  let first = null;
  for (let n = i + 1; n < lines.length && n <= i + 400; n++) {
    if (goRaceAccess.test(lines[n]) || lines[n] === '') continue;
    if (!/^ {2}\S/.test(lines[n])) break;
    const frame = goFrame.exec(lines[n+1]);
    if (!frame) continue;
    const location = {file: frame[1], line: Number(frame[2])};
    if (!goLibraryFrame(lines[n], frame[1])) return location;
    first ??= location;
    n++;
  }
  return first;
}

// Node.js prints an uncaught error below "file:line", the source line, a caret and an empty line.
function nodeCrashHeader(lines, i) {
  if (lines[i-1] !== '' || !/^[ \t]*\^+$/.test(lines[i-2] ?? '')) return null;
  const header = /^(\S.*):([1-9]\d{0,8})$/.exec(lines[i-4] ?? '');
  return header && {source: header[1], file: nodeFile(header[1]), line: Number(header[2]), column: lines[i-2].indexOf('^') + 1};
}
// The source line can name an error too, as in "throw new ERR_MODULE_NOT_FOUND(".
function isNodeCrashSource(lines, i) {
  return /^[ \t]*\^+$/.test(lines[i+1] ?? '') && nodeError.test(lines[i+3] ?? '') && nodeCrashHeader(lines, i + 3) !== null;
}
// The path of a file on disk, also from a file:// URL. Null for node:internal, <anonymous> and the like.
function nodeFile(path) {
  if (path.startsWith('file:///')) {
    path = path.slice(/^file:\/\/\/[A-Za-z]:/.test(path) ? 8 : 7);
    try { path = decodeURIComponent(path); } catch { /* A stray % belongs to the name. */ }
  }
  return /^(?:\/|[A-Za-z]:[\\/])/.test(path) ? path : null;
}
// The first frame outside Node.js and node_modules in the stack of the error on line i.
function nodeStackLocation(lines, i) {
  let inStack = false;
  for (let n = i + 1; n < lines.length && n <= i + 60 && lines[n] !== ''; n++) {
    if (!/^\s+at /.test(lines[n])) {
      // The message can continue on the next lines, and "Require stack:" can follow it.
      if (inStack) break;
      continue;
    }
    inStack = true;
    // The properties of the error follow the last frame in braces.
    const at = /:([1-9]\d{0,8}):([1-9]\d{0,8})(\)?)(?: \{)?$/.exec(lines[n]);
    if (!at) continue;
    const frame = lines[n].slice(0, at.index).replace(/^\s+at (?:async )?/, '');
    const open = at[3] ? frame.search(/ \((?:file:\/\/\/|\/|[A-Za-z]:[\\/])/) : -1;
    const file = nodeFile(open < 0 ? frame : frame.slice(open + 2));
    if (file && !/[\\/]node_modules[\\/]/.test(file)) return {file, line: Number(at[1]), column: Number(at[2])};
  }
  return null;
}
// A printed error ends with its properties. Its code is often part of the message too.
function repeatsNodeCode(lines, i) {
  const code = /^\s+code: '([A-Z][A-Z\d_]{2,60})',?$/.exec(lines[i])?.[1];
  if (!code) return false;
  for (let n = i - 1; n >= 0 && n >= i - 60 && lines[n] !== ''; n--)
    if (lines[n].includes(code)) return true;
  return false;
}
function nodeExceptionDetails(name, base) {
  if (name === 'SyntaxError') return {...base, title: 'JavaScript syntax error', cause: 'Node.js could not parse the code at the reported line.',
    steps: ['node --check <file>', 'Compare the Node.js version with the syntax that the file uses.']};
  // Other names can come from the project, so they stay out of the report.
  return /^(?:Type|Reference|Range|URI|Eval)Error$/.test(name) ? {...base, title: `Uncaught ${name}`} : base;
}

// Box-drawing "│ Error:" is unambiguously Terraform/OpenTofu, even without a
// source line (for example backend or state-lock errors). Plain "Error:" needs
// a Terraform "on <file>.tf line <N>" line nearby so generic errors do not match.
function terraformErrorLocation(lines, i) {
  const boxed = terraformBoxError.test(lines[i]);
  const limit = Math.min(lines.length, i + (boxed ? 13 : 7));
  for (let j = i + 1; j < limit; j++) {
    const row = lines[j];
    if (boxed) {
      if (/^[ \t]*[╵╷]/.test(row) || /^[ \t]*│[ \t]*(?:Error|Warning):[ \t]/.test(row)) break;
      if (!/^[ \t]*│/.test(row) && row.trim() !== '') break;
    } else {
      if (/^[ \t]*(?:Error|Warning):[ \t]/.test(row)) break;
    }
    const match = terraformLocation.exec(row);
    if (match) return {file: match[1], line: Number(match[2])};
  }
  return boxed ? null : undefined;
}

// An error that cargo prints goes on until a line that is neither blank, indented nor "Caused by:".
function findInCargoError(lines, i, pattern) {
  for (let j = i + 1; j < lines.length && /^(?:\s|Caused by:$|$)/.test(lines[j]); j++) {
    const match = pattern.exec(lines[j].trimStart());
    if (match) return match;
  }
  return null;
}
// cargo indents the output of a build script, so its panic is not a finding of its own.
function cargoBuildScriptLocation(lines, i) {
  const at = findInCargoError(lines, i, rustPanic);
  return at && {file: at[1], line: Number(at[2]), column: Number(at[3])};
}
function cargoManifestLocation(lines, i, file) {
  const arrow = cargoArrow.exec(lines[i+1]);
  if (arrow) return {file: arrow[1], line: Number(arrow[2]), column: Number(arrow[3])};
  if (!file) return undefined;
  const at = findInCargoError(lines, i, tomlError);
  return at && {file, line: Number(at[1]), column: Number(at[2])};
}
// After a broken manifest of a dependency, cargo adds that it failed to get this dependency.
function followsManifestError(lines, i) {
  let j = i - 1;
  while (j > 0 && /^ *(?:\d+ +)?\|/.test(lines[j])) j--;
  return j >= 0 && cargoArrow.test(lines[j]);
}

// rustc names an error code in the header. Clippy names the lint in the notes
// of the same diagnostic, which ends at a blank line.
function rustDetails(lines, i, code, base) {
  if (code) return {title: `Rust compiler error ${code}`, cause: base.cause, steps: [`rustc --explain ${code}`, ...base.steps]};
  for (let j = i + 1; j <= i + 60 && lines[j]?.trim(); j++) {
    const lint = /\bclippy::([a-z][a-z0-9_-]{0,63})\b/.exec(lines[j]);
    if (!lint) continue;
    const name = lint[1].replace(/-/g, '_');
    return {
      title: `Clippy lint ${name} denied`,
      cause: 'A Clippy lint set to deny, for example by -D warnings, rejected the code at the reported location.',
      steps: [`cargo clippy --explain ${name}`, 'Change the code as the lint suggests, or allow the lint where it does not apply and say why.'],
    };
  }
  return base;
}

// The first frame with a source location is where the test stopped. Stop at the
// next test result so another test's trace is never used.
function dotnetTestLocation(lines, i) {
  for (let j = i + 1; j < lines.length && j <= i + 200; j++) {
    if (dotnetResult.test(lines[j]) || /^(?:Passed|Failed)!\s/.test(lines[j])) break;
    // Check the cheap suffix first; the frame pattern backtracks over each " in ".
    const frame = /:line \d{1,9}$/.test(lines[j]) && dotnetFrame.exec(lines[j]);
    if (frame) return {file: frame[1], line: Number(frame[2])};
  }
  return null;
}

// Only skip a timed summary directly after the corresponding test output.
// Benchmarks may print both coverage and an exit status after FAIL.
function endsGoFailure(lines, i, kind) {
  let last = i - 1;
  if (kind === 'go-panic' && goFrame.test(lines[last])) return true;
  if (/^exit status \d+$/.test(lines[last])) last--;
  if (/^coverage: (?:\[no statements\]|\d+(?:\.\d+)?% of statements(?: in .+)?)$/.test(lines[last])) last--;
  return lines[last] === 'FAIL';
}

export function analyze(input) {
  if (BufferByteLength(input) > MAX_BYTES) throw new Error('Log exceeds 2 MiB; split it before analysis.');
  if (input.includes('\0') || /^\uFEFF?PK(?:\x03\x04|\x05\x06|\x07\x08)/.test(input)) throw new Error('Binary log.');
  const text = input.replace(/^\uFEFF/,'').replace(/\r\n?/g,'\n');
  let start=0, count=1;
  for (let i=0; i<text.length; i++) {
    if (text[i]==='\n') {
      start=i+1;
      if (++count>60000) throw new Error('Too many lines.');
    } else if (i-start>=16384) throw new Error('Line too long.');
  }
  const lines = sanitize(text).split('\n'), findings = new Map();
  let pythonLocation = null;
  // In verbose mode the assertion precedes the FAIL line. Parallel subtests
  // can interleave, so keep their locations by name only while parsing.
  const goLocations = new Map();
  const failedBuildPackages = new Set();
  const ambiguousVetPackages = new Set();
  let runningTest, goRuntimeFailure = null;
  // A section title can repeat in another module. Keep only unambiguous lookups.
  const pytestSections = new Map();
  function rememberSection(key, section) {
    pytestSections.set(key, pytestSections.has(key) ? null : section);
  }
  let pytestSection = null;
  // MSBuild repeats each error between "Build FAILED." and "N Error(s)".
  let msbuildSummary = false;
  // After "error during build:" Vite prints the error it already reported again.
  let viteRepeat = false;
  // Inside a Jest or Vitest failure block; Jest repeats every block in its summary.
  let jsTestBlock = false, jestSummary = false;
  // Maven repeats each compiler error between "Failed to execute goal" and "-> [Help 1]".
  let mavenSummary = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === 'Build FAILED.') msbuildSummary = true;
    else if (/^\s*\d+ Error\(s\)$/.test(line)) msbuildSummary = false;
    if (line === 'error during build:') viteRepeat = true;
    else if (/^vite v\d/.test(line)) viteRepeat = false;
    if (jsTestEnd.test(line)) jsTestBlock = false;
    if (line === 'Summary of all failing tests') jestSummary = true;
    else if (line.startsWith('Test Suites:')) jestSummary = false;
    if (/^\[ERROR\] Failed to execute goal .*: Compilation failure/.test(line)) mavenSummary = true;
    else if (line === '[ERROR] -> [Help 1]') mavenSummary = false;
    if (line.startsWith('=== ')) {
      runningTest = /^=== (?:RUN|CONT|NAME)\s+(\S+)/.exec(line)?.[1];
      if (runningTest && line.startsWith('=== RUN')) goLocations.delete(runningTest);
    } else if (runningTest) {
      const frame = goTestLocation(line);
      if (frame) goLocations.set(runningTest, frame);
      if (/^\s*--- |^\S/.test(line)) runningTest = undefined;
    }
    if (goLocations.size) {
      const done = /^[ \t]*--- (?:PASS|SKIP): (\S+)/.exec(line);
      if (done) goLocations.delete(done[1]);
      if (line === 'PASS' || line === 'FAIL') goLocations.clear();
    }
    const section = pytestHeader.exec(line);
    if (section) {
      pytestSection = {name: section[1], location: null};
      rememberSection(section[1], pytestSection);
    } else if (/^={3,} /.test(line)) {
      pytestSection = null;
      if (/^={3,} (?:test session starts|FAILURES) =+/.test(line)) pytestSections.clear();
    } else if (/^-{3,} Captured /.test(line)) {
      pytestSection = null;
    } else if (pytestSection) {
      const frame = pytestFrame.exec(line);
      if (frame) {
        if (!pytestSection.location)
          rememberSection(frame[1] + '\0' + pytestSection.name, pytestSection);
        pytestSection.location = {file: frame[1], line: Number(frame[2])};
      }
    }
    // Keep the deepest project frame, or the deepest frame when all are library code.
    const py = pythonFrame.exec(line);
    if (py && (!pythonLocation || isPythonLibrary(pythonLocation.file) || !isPythonLibrary(py[1])))
      pythonLocation = {file: py[1], line: Number(py[2])};
    if (!line.trim() || line.endsWith('Traceback (most recent call last):')) pythonLocation = null;
    const loc = line.match(/(?:^|\s)([^\s():]+\.[A-Za-z0-9]+)(?:\((\d{1,9}),(\d{1,9})\)|:(\d{1,9})\b(?::(\d{1,9})\b)?)/);
    if (isNodeCrashSource(lines, i) || repeatsNodeCode(lines, i)) continue;
    let explained = false;
    for (const r of rules) {
      const match = r.pattern.exec(line);
      if (!match) continue;
      const cpp = r.id === 'cpp-compiler' && match;
      let location = cpp ? {file: cpp[1], line: Number(cpp[2]), column: Number(cpp[3])}
        : loc ? {file: loc[1], line: Number(loc[2] || loc[4]), column: Number(loc[3] || loc[5] || 1)} : (r.id.startsWith('python-') ? pythonLocation : null);
      if (r.category === 'database') {
        // "127.0.0.1:5432" is a host and port, not a source location. Without it,
        // repeated connection retries collapse into one summary item.
        location = null;
      } else if (r.id === 'go-module') {
        const header = /^# (\S+)(?: \[(\S+)\])?$/.exec(lines[i-1]);
        if (match[1]) {
          if (match[1].includes(' ') && !/^\S*[\\/]/.test(match[1]) && !header) continue;
          location = {file: match[1], line: Number(match[2]), column: Number(match[3])};
        } else {
          location = null;
        }
        if (header) {
          const tested = header[2]?.match(/^(.+)\.test$/)?.[1];
          failedBuildPackages.add(tested && header[1] === tested + '_test' ? tested : header[1]);
        }
      } else if (r.id === 'go-build') {
        if (goModule.test(line)) continue;
        const header = /^# (\S+)(?: \[(\S+)\])?$/.exec(lines[i-1]);
        // Accept spaces in paths without treating prose before a bare filename as a path.
        if (match[1].includes(' ') && !/^\S*[\\/]/.test(match[1]) && !header) continue;
        location = {file: match[1], line: Number(match[2]), column: Number(match[3])};
        // go test can put a second, bracketed package header before a vet diagnostic.
        const vet = /^# \[(\S+)\]$/.exec(lines[i-1])?.[1];
        if (vet && lines[i-2] === '# ' + vet) {
          // External tests report pkg_test, but pkg_test can itself be a real package.
          // A workspace directory can match neither name, e.g. component/ for component/v2.
          const dir = match[1].split(/[\\/]/).at(-2);
          const name = vet.split('/').at(-1);
          const maybeExternal = vet.endsWith('_test') && match[1].endsWith('_test.go');
          if (!maybeExternal || name === dir) failedBuildPackages.add(vet);
          else if (name.slice(0, -5) === dir) failedBuildPackages.add(vet.slice(0, -5));
          else ambiguousVetPackages.add(vet);
        } else if (header) {
          // External tests print "# pkg_test [pkg.test]" but summarize pkg.
          const tested = header[2]?.match(/^(.+)\.test$/)?.[1];
          failedBuildPackages.add(tested && header[1] === tested + '_test' ? tested : header[1]);
        }
      } else if (r.id === 'go-test') {
        // Both t.Log and t.Error print source lines. Prefer the last one, as in verbose mode.
        location = goLocations.get(match[1]) || null;
        for (let j = i + 1; j < lines.length; j++) {
          if (goRaceNote.test(lines[j])) continue;
          const frame = goTestLocation(lines[j]);
          if (!frame) break;
          location = frame;
        }
        goLocations.delete(match[1]);
        if (!location && goTest.exec(lines[i+1])?.[1].startsWith(match[1] + '/')) continue;
        goRuntimeFailure = r.id;
      } else if (r.id === 'go-panic') {
        location = goPanicLocation(lines, i);
        if (location === undefined) continue;
        goRuntimeFailure = r.id;
      } else if (r.id === 'go-race') {
        location = goRaceLocation(lines, i);
        if (location === undefined) continue;
        goRuntimeFailure = r.id;
      } else if (r.id === 'rust-compiler') {
        const at = match[2] ? match.slice(2, 5) : rustArrow.exec(lines[i+1])?.slice(1, 4);
        if (!at) continue;
        location = {file: at[0], line: Number(at[1]), column: Number(at[2])};
      } else if (r.id === 'rust-panic') {
        location = {file: match[1], line: Number(match[2]), column: Number(match[3])};
      } else if (r.id === 'cargo-build-script') {
        location = cargoBuildScriptLocation(lines, i);
      } else if (r.id === 'cargo-manifest') {
        location = cargoManifestLocation(lines, i, match[1]);
        if (location === undefined) continue;
      } else if (r.id === 'cargo-dependency') {
        if (followsManifestError(lines, i)) continue;
        location = null;
      } else if (r.id === 'rust-linker' || r.id === 'cargo-lock') {
        location = null;
      } else if (r.id === 'dotnet-compiler') {
        location = {file: match[1], line: Number(match[2]), column: Number(match[3])};
        if (msbuildSummary && findings.has(findingKey({id: r.id, location}))) continue;
      } else if (r.id === 'dotnet-test') {
        location = dotnetTestLocation(lines, i);
      } else if (r.id === 'net-connect') {
        // A refused PostgreSQL connection is explained by the database rule.
        if (rules.find(x => x.id === 'db-connect').pattern.test(line)) continue;
      } else if (r.id === 'js-module') {
        // TS2307 and Go module errors say "Cannot find module" too; their own findings cover them.
        if (typescriptError.test(line) || goModule.test(line)) continue;
        const webpack = webpackHeader.exec(lines[i-1] ?? '');
        if (/\[ERROR\] Could not resolve\b/.test(line)) location = esbuildFrame(lines, i);
        // Vite names only the importing file, with no line to point at.
        else if (/\[vite\]: Rollup failed to resolve import\b/.test(line)) location = null;
        else if (webpack) location = {file: webpack[1], line: Number(webpack[2]), column: Number(webpack[3]) + 1};
        else if (nodeError.test(line)) location = nodeStackLocation(lines, i);
        if (viteRepeat && findings.has(findingKey({id: r.id, location}))) continue;
      } else if (r.id === 'node-require-esm') {
        location = nodeStackLocation(lines, i);
      } else if (r.id === 'node-unhandled-rejection') {
        if (explained) continue;
        if (match[1] && !/^(?:node:)?internal\/process\/promises(?:\.js)?$/.test(nodeCrashHeader(lines, i)?.source)) continue;
        // Node.js 14 and older print a second warning without a stack for the same rejection.
        if (/Warning: Unhandled promise rejection\. /.test(line) && [...findings.values()].some(f => f.id === r.id)) continue;
        location = nodeStackLocation(lines, i);
      } else if (r.id === 'node-exception') {
        const header = nodeCrashHeader(lines, i);
        if (!header || explained) continue;
        // The stack of a syntax error starts at the file that loads the broken one.
        location = (match[1] === 'SyntaxError' && header.file ? null : nodeStackLocation(lines, i)) ??
          (header.file && {file: header.file, line: header.line, column: header.column});
      } else if (r.id === 'esbuild-error') {
        location = match[1] ? {file: match[1], line: Number(match[2]), column: Number(match[3]) + 1} : esbuildFrame(lines, i);
        if (viteRepeat && findings.has(findingKey({id: r.id, location}))) continue;
      } else if (r.id === 'jvm-compiler') {
        const m = mavenError.exec(line) || javacError.exec(line);
        const k = !m && kotlinError.exec(line);
        location = m ? {file: m[1], line: Number(m[2]), ...(m[3] ? {column: Number(m[3])} : {})}
          : {file: k[1], line: Number(k[2] || k[4]), column: Number(k[3] || k[5])};
        if (mavenSummary && findings.has(findingKey({id: r.id, location}))) continue;
      } else if (r.id === 'jvm-dependency') {
        location = null;
      } else if (r.id === 'jvm-build-failed') {
        // Only a lead when nothing more specific explains the failure.
        if ([...findings.values()].some(f => f.id === 'jvm-compiler' || f.id === 'jvm-dependency')) continue;
        location = null;
      } else if (r.id === 'helm-template') {
        location = {file: match[1], line: Number(match[2]), column: Number(match[3])};
      } else if (r.id === 'kubernetes-manifest') {
        // Only kubectl's own parse error has a line in the reported file.
        const parse = kubectlParse.exec(line);
        location = parse ? {file: parse[1], line: Number(parse[2])} : null;
      } else if (r.id === 'python-key' || r.id === 'python-syntax' || r.id === 'python-indentation' || (r.id === 'python-import' && !/cannot import name/i.test(line))) {
        // Without a frame the line can be a caught exception or another language's error.
        if (!pythonLocation) continue;
        location = pythonLocation;
      } else if (r.id === 'pytest-failure') {
        // The header spells "file::Class::test" as "Class.test".
        const name = match[2].replace(/::/g, '.');
        const section = pytestSections.get(match[1] + '\0' + name) ?? pytestSections.get(name);
        location = section?.location ?? null;
      } else if (r.id === 'terraform') {
        location = terraformErrorLocation(lines, i);
        if (location === undefined) continue;
      } else if (r.id === 'js-test-failure') {
        const vitest = !line.includes('●');
        location = jsTestLocation(lines, i, vitest);
        jsTestBlock = true;
      } else if (r.id === 'test-failure') {
        if (pytestFailed.test(line)) continue;
        if (line.startsWith('AssertionError')) location = pythonLocation ?? location;
        // unittest counts the failures it already printed with their tracebacks.
        if (/^FAILED \((?:failures|errors)=\d/.test(line) &&
            [...findings.values()].some(f => f.location && (f.id === 'test-failure' || f.id.startsWith('python-')))) continue;
        // Jest and Vitest failures are reported per test, with a location.
        if (jsTestBlock || (/^FAIL\s/.test(line) && jestFileHasBlocks(lines, i))) continue;
        if (/\bTests:\s+\d+ failed/.test(line) && [...findings.values()].some(f => f.id === 'js-test-failure')) continue;
        const buildSummary = /^FAIL\t(\S+)\s+\[(?:build|setup) failed\]$/.exec(line);
        if (buildSummary) {
          const pkg = buildSummary[1];
          // Use the summary once if the source path could not distinguish pkg from pkg_test.
          if (failedBuildPackages.delete(pkg) || ambiguousVetPackages.delete(pkg) ||
              ambiguousVetPackages.delete(pkg + '_test')) continue;
        }
        const testSummary = /^FAIL\t\S+\s+\d+\.\d+s$/.test(line);
        if (testSummary) {
          const repeated = goRuntimeFailure && endsGoFailure(lines, i, goRuntimeFailure);
          goRuntimeFailure = null;
          if (repeated) continue;
        }
      }
      const detail = r.id === 'docker-build' ? dockerBuildDetails(line, r)
        : r.id === 'typescript' ? typescriptDetails(line, r)
        : r.id === 'python-import' ? pythonImportDetails(line, r)
        : r.id === 'rust-compiler' ? rustDetails(lines, i, match[1] || match[5], r)
        : r.id === 'dotnet-compiler' ? {...r, title: `C# compiler error ${match[4]}`}
        : r.id === 'js-test-failure' ? jsTestDetails(line, !line.includes('●'), r)
        : r.id === 'node-exception' ? nodeExceptionDetails(match[1], r)
        : r.id === 'jvm-compiler' && kotlinError.test(line) ? {...r, title: 'Kotlin compilation failed'}
        : r.id === 'jvm-build-failed' ? {...r, title: line.startsWith('FAILURE') ? 'Gradle build failed' : 'Maven build failed'} : r;
      explained = true;
      // GCC and Clang report the same missing include from different translation units.
      const header = cpp && cpp[4].match(/^(?:'([^']+)' file not found|(.+): No such file or directory)$/);
      // One TypeScript finding per code and file, so noisy tsc output stays short.
      const code = r.id === 'typescript' && location ? typescriptError.exec(line)[1] : null;
      const key = header ? JSON.stringify([r.id, 'include', header[1] || header[2]])
        : code ? typescriptKey(code, location.file)
        : findingKey({id:r.id, location, title:detail.title});
      const existing = findings.get(key);
      // Jest repeats the original failure blocks inside its summary.
      if (existing && jestSummary && jsTestBlock) continue;
      if (existing) {
        existing.occurrences++;
        if (code) addTypescriptSample(existing, location);
        if (r.id === 'docker-build' && detail.title !== r.title && existing.title === r.title) {
          existing.title = detail.title;
          existing.cause = detail.cause;
          existing.steps = detail.steps;
        }
        continue;
      }
      findings.set(key, {id:r.id, category:r.category, severity:'error', title:detail.title, cause:detail.cause, confidence:'pattern-match', location, logLine:i+1, evidence:r.id+' at log line '+(i+1), occurrences:1, steps:detail.steps, automaticFix:false, ...(code ? {sampleLocations:[location]} : {})});
      if (findings.size >= 200) break;
    }
    if (findings.size >= 200) break;
  }
  return {schemaVersion:1, totalLines:lines.length, findings:Array.from(findings, exportFinding), recognized:findings.size > 0, note: findings.size ? 'Pattern matches are diagnostic leads, not proof of root cause. Review commands before use.' : 'No supported signature matched. This does not mean the build passed.', sanitizedLog:''};
}
function BufferByteLength(value) { return new TextEncoder().encode(value).length; }
export function compare(before, after) {
  const old = new Set(before.findings.map(comparisonKey)), current = new Set(after.findings.map(comparisonKey));
  return {added:after.findings.filter(f=>!old.has(comparisonKey(f))), resolved:before.findings.filter(f=>!current.has(comparisonKey(f))), recurring:after.findings.filter(f=>old.has(comparisonKey(f))), note:'Resolved means absent from this log, not independently verified fixed.'};
}
export function limitReport(report, top) {
  if (!Number.isInteger(top) || top < 1) throw new Error('--top expects a positive integer.');
  const ranked = report.findings
    .map((finding, index) => ({finding, index}))
    .sort((a, b) => b.finding.occurrences - a.finding.occurrences || a.index - b.index)
    .map(({finding}) => finding);
  return {...report, findings: ranked.slice(0, top), hiddenFindings: Math.max(0, ranked.length - top)};
}
export function markdown(report) {
  const safe = s => String(s).replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/`/g, '').replace(/\r?\n/g, ' ');
  return ['# DevRescue report', '', report.note, '', ...report.findings.flatMap(f=>[
    `## ${safe(f.title)}`, `${f.location ? `${safe(f.location.file).replace(/[^a-zA-Z0-9 .\/-]/g,c=>'&#'+c.charCodeAt(0)+';')}:${f.location.line} · ` : ''}Log line ${f.logLine} · ${f.occurrences} occurrence(s)`, '', `> ${safe(f.evidence)}`, '', safe(f.cause), '', ...f.steps.map(s=>`- ${safe(s)}`), ''
  ]), ...(report.hiddenFindings ? [`_${report.hiddenFindings} more grouped finding(s) hidden by --top. Run without --top to see all._`, ''] : [])].join('\n');
}
export function summaryLine(report) {
  const findings = report.findings ?? [];
  const total = findings.reduce((sum, f) => sum + (f.occurrences ?? 1), 0);
  const signatures = findings.length;
  let topCategory = 'none';
  if (signatures > 0) {
    const counts = new Map();
    for (const f of findings) {
      const cat = f.category || 'unknown';
      const entry = counts.get(cat) ?? {occurrences: 0, groups: 0};
      entry.occurrences += f.occurrences ?? 1;
      entry.groups += 1;
      counts.set(cat, entry);
    }
    let best = null;
    for (const [cat, stats] of counts) {
      if (!best || stats.occurrences > best.occurrences || (stats.occurrences === best.occurrences && stats.groups > best.groups)) {
        best = {cat, ...stats};
      }
    }
    topCategory = best.cat;
  }
  return `DevRescue: ${total} ${total === 1 ? 'finding' : 'findings'} (${signatures} ${signatures === 1 ? 'signature' : 'signatures'}) · top category: ${topCategory}`;
}


function sarifLocation({file, line, column}) {
  if (exportPath(file) === omittedPath || /^[\\/]/.test(file) ||
      !Number.isSafeInteger(line) || line < 1) return;
  const parts = file.split(/[\\/]/).filter(part => part && part !== '.');
  if (!parts.length) return;
  const uri = parts.map(encodeURIComponent).join('/');
  const region = {startLine: line};
  if (Number.isSafeInteger(column) && column > 0) region.startColumn = column;
  return {physicalLocation: {artifactLocation: {uri}, region}};
}

export function sarif(report) {
  const driver = {name: 'DevRescue', rules: []};
  const indices = new Map();
  const results = report.findings.map(f => {
    if (!indices.has(f.id)) {
      indices.set(f.id, driver.rules.length);
      driver.rules.push({
        id: f.id, shortDescription: {text: f.title}, fullDescription: {text: f.cause},
        properties: {tags: [f.category]},
      });
    }
    const result = {
      ruleId: f.id, ruleIndex: indices.get(f.id), level: f.severity,
      message: {text: f.title + ' (' + f.evidence + ')'},
      properties: {occurrences: f.occurrences, logLine: f.logLine},
    };
    // A line in the input log is evidence, never a source location.
    const location = f.location && sarifLocation(f.location);
    if (location) result.locations = [location];
    return result;
  });
  return {version: '2.1.0', runs: [{tool: {driver}, results}]};
}

function xmlEscape(value) {
  return String(value)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function junitFile(location) {
  if (!location) return null;
  const safe = exportPath(location.file);
  if (safe === omittedPath || /^[\\/]/.test(safe) ||
      !Number.isSafeInteger(location.line) || location.line < 1) return null;
  const parts = safe.split(/[\\/]/).filter(part => part && part !== '.');
  return parts.length ? parts.join('/') : null;
}

export function junit(report) {
  const count = report.findings.length;
  const cases = report.findings.map(f => {
    const file = junitFile(f.location);
    const locLabel = file ? `${file}:${f.location.line}` : null;
    const name = locLabel ? `${f.title} (${locLabel})` : `${f.title} (${f.evidence})`;
    const fileAttr = file ? ` file="${xmlEscape(file)}"` : '';
    const header = `${locLabel ? `${locLabel} · ` : ''}Log line ${f.logLine} · ${f.occurrences} occurrence(s)`;
    const detail = [header, f.cause, ...f.steps.map(s => `- ${s}`)].join('\n');
    return [
      `    <testcase classname="${xmlEscape(f.category)}" name="${xmlEscape(name)}"${fileAttr}>`,
      `      <failure type="${xmlEscape(f.id)}" message="${xmlEscape(`${f.title} (${f.evidence})`)}">${xmlEscape(detail)}</failure>`,
      '    </testcase>',
    ].join('\n');
  });
  if (report.hiddenFindings) {
    cases.push(`    <system-out>${xmlEscape(`${report.hiddenFindings} more grouped finding(s) hidden by --top. Run without --top to see all.`)}</system-out>`);
  }
  const body = cases.length
    ? `  <testsuite name="DevRescue" tests="${count}" failures="${count}">\n${cases.join('\n')}\n  </testsuite>`
    : `  <testsuite name="DevRescue" tests="0" failures="0"/>`;
  return `<?xml version="1.0" encoding="UTF-8"?>\n<testsuites name="DevRescue" tests="${count}" failures="${count}">\n${body}\n</testsuites>`;
}
