"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MAX_BYTES = void 0;
exports.stripAnsi = stripAnsi;
exports.redact = redact;
exports.validateText = validateText;
exports.analyze = analyze;
exports.compareLogs = compareLogs;
exports.exportFindings = exportFindings;
exports.toJSON = toJSON;
exports.toMarkdown = toMarkdown;
// eslint-disable-next-line no-control-regex -- ESC is the control char that defines an ANSI sequence
const ANSI = /\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])/g;
function stripAnsi(s) {
    return s.replace(ANSI, "");
}
const REDACTORS = [
    [
        /\b([a-z][a-z0-9+.-]{0,30}:\/\/)([^:/\s@]+):([^@\s/]+)@/gi,
        (_m, p, u) => `${p}${u}:[REDACTED]@`,
    ],
    [
        /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|$)/g,
        "[REDACTED_PRIVATE_KEY]",
    ],
    [/\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "[REDACTED_GITHUB_TOKEN]"],
    [
        /\b(sk-[A-Za-z0-9_-]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|npm_[A-Za-z0-9]{30,})\b/g,
        "[REDACTED_TOKEN]",
    ],
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]"],
    [/(authorization[ \t]*:[ \t]*)[^\r\n]+/gi, "$1[REDACTED]"],
    [/^([ \t]*(?:export[ \t]+)?[A-Z_][A-Z0-9_]*=)[^\r\n]+/gm, "$1[REDACTED]"],
    [
        /\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)/gi,
        "$1[REDACTED]",
    ],
];
function redact(s) {
    let count = 0, text = s;
    for (const [re, rep] of REDACTORS) {
        const single = new RegExp(re.source, re.flags.replace("g", ""));
        text = text.replace(re, (...args) => {
            count++;
            return typeof rep === "string" ? (args[0] ?? "").replace(single, rep) : rep(...args);
        });
    }
    return { text, count };
}
const RULES = [
    {
        id: "ts-diagnostic",
        title: (m) => `TypeScript error ${m[4]}`,
        category: "typescript",
        severity: "error",
        confidence: 0.95,
        pattern: /(?<![\w./\\-])([\w./\\-]+\.(?:tsx?|mts|cts))[(:](\d+)[,:](\d+)\)?:?\s*(?:-\s*)?error\s+(TS\d{1,5}):\s*(.+)/,
        location: (m) => `${m[1]}:${m[2]}:${m[3]}`,
        key: (m) => `${m[4]}|${m[1]}`,
        explanation: "The TypeScript compiler reported a type or syntax error at a specific file and line.",
        commands: ["npx tsc --noEmit --pretty", "npx tsc --noEmit --listFiles | head"],
        warnings: ["Avoid silencing with `any` or `@ts-ignore`; fix the underlying type."],
    },
    {
        id: "py-missing-module",
        title: "Python module not found",
        category: "python",
        severity: "error",
        confidence: 0.95,
        pattern: /ModuleNotFoundError: No module named ['"]([\w.]+)['"]/,
        key: (m) => m[1],
        location: (m) => `module ${m[1]}`,
        supersedes: ["py-traceback"],
        explanation: "Python could not import a module. It is likely not installed in the active interpreter/virtualenv.",
        commands: [
            "python -m pip --version",
            "python -m pip install <package>",
            'python -c "import sys; print(sys.executable)"',
        ],
        warnings: [
            "The import name may differ from the PyPI package name (e.g. cv2 → opencv-python). Verify before installing.",
        ],
    },
    {
        id: "py-traceback",
        title: "Python exception traceback",
        category: "python",
        severity: "error",
        confidence: 0.8,
        pattern: /File "([^"]+)", line (\d+)/,
        location: (m) => `${m[1]}:${m[2]}`,
        key: () => "tb",
        explanation: "A Python exception was raised. The last frame in the traceback is usually closest to the cause.",
        commands: ["python -X dev <script.py>", "python -m pdb <script.py>"],
    },
    {
        id: "npm-eresolve",
        title: "npm peer dependency conflict (ERESOLVE)",
        category: "npm",
        severity: "error",
        confidence: 0.95,
        pattern: /npm (?:ERR!|error) (?:code )?ERESOLVE/,
        key: () => "x",
        explanation: "npm could not resolve a dependency tree because peer dependency ranges conflict.",
        commands: ["npm ls <package>", "npm explain <package>", "npm install --legacy-peer-deps"],
        warnings: [
            "--legacy-peer-deps / --force may install incompatible versions. Prefer aligning versions first.",
        ],
    },
    {
        id: "npm-missing-script",
        title: "npm script not found",
        category: "npm",
        severity: "error",
        confidence: 0.95,
        pattern: /(?:Missing script:\s*"?([\w:-]+)"?|error: script "?([\w:-]+)"? not found)/i,
        key: (m) => m[1] || m[2],
        location: (m) => `package.json scripts.${m[1] || m[2]}`,
        explanation: "The requested script is not defined in package.json in the current directory.",
        commands: ["npm run", "cat package.json", "pwd"],
    },
    {
        id: "enospc",
        title: "No space left / file watcher limit (ENOSPC)",
        category: "system",
        severity: "critical",
        confidence: 0.9,
        pattern: /ENOSPC|No space left on device|System limit for number of file watchers reached/i,
        key: () => "x",
        explanation: "Either the disk is full or (on Linux) the inotify file watcher limit was reached.",
        commands: [
            "df -h",
            "du -sh node_modules .next dist 2>/dev/null",
            "cat /proc/sys/fs/inotify/max_user_watches",
        ],
        warnings: [
            "Review before deleting files; raising inotify limits requires sudo and persists system-wide.",
        ],
    },
    {
        id: "eaddrinuse",
        title: "Port already in use (EADDRINUSE)",
        category: "system",
        severity: "error",
        confidence: 0.95,
        pattern: /EADDRINUSE[^\n]*?(?::(\d{2,5}))?|address already in use[^\n]*?(?::(\d{2,5}))?/i,
        key: (m) => m[1] || m[2] || "x",
        location: (m) => (m[1] || m[2] ? `port ${m[1] || m[2]}` : undefined),
        explanation: "Another process is already listening on the port this app wants.",
        commands: ["lsof -i :<port>", "netstat -ano | findstr :<port>   # Windows"],
        warnings: ["Confirm which process owns the port before stopping it."],
    },
    {
        id: "oom",
        title: "Out of memory",
        category: "system",
        severity: "critical",
        confidence: 0.9,
        pattern: /JavaScript heap out of memory|FATAL ERROR: .{0,512}Allocation failed|OOMKilled|Killed process \d+|MemoryError|exit code:?\s*137/i,
        key: () => "x",
        explanation: "The process exceeded available memory (Node heap limit, container limit, or system OOM killer).",
        commands: [
            "free -h",
            "NODE_OPTIONS=--max-old-space-size=4096 npm run build",
            "docker stats --no-stream",
        ],
        warnings: ["Raising memory limits can hide leaks; check for unbounded growth."],
    },
    {
        id: "docker-daemon",
        title: "Docker daemon not reachable",
        category: "docker",
        severity: "error",
        confidence: 0.95,
        pattern: /Cannot connect to the Docker daemon|error during connect:.{0,512}docker|Is the docker daemon running/i,
        key: () => "x",
        explanation: "The Docker CLI cannot reach the daemon. It may be stopped or the context/socket is wrong.",
        commands: ["docker context ls", "docker info", "systemctl status docker"],
    },
    {
        id: "docker-permission",
        title: "Docker socket permission denied",
        category: "docker",
        severity: "error",
        confidence: 0.9,
        pattern: /permission denied while trying to connect to the Docker daemon socket/i,
        key: () => "x",
        supersedes: ["docker-daemon"],
        explanation: "Your user lacks permission on /var/run/docker.sock.",
        commands: ["ls -l /var/run/docker.sock", "groups", "sudo usermod -aG docker $USER"],
        warnings: ["Docker group membership is root-equivalent. Log out/in after changing groups."],
    },
    {
        id: "docker-build",
        title: "Docker build failed",
        category: "docker",
        severity: "error",
        confidence: 0.9,
        pattern: /^(?:#\d+\s+)?(?:ERROR:\s*)?failed to solve(?: with frontend [^:\r\n]{1,120})?:\s+\S|\bERROR\s+\[[^\]\r\n]{1,120}\]\s+(?:RUN|COPY|ADD)\b|\bexecutor failed running\b|\bprocess\s+"[^"\r\n]{1,512}"\s+did not complete successfully:\s*exit code:\s*[1-9]\d*|^The command '.{1,512}' returned a non-zero code:\s*[1-9]\d*/i,
        key: () => "docker-build",
        explanation: "Docker reported a failed build stage or solve. Read the failing instruction and the lines above it before rebuilding.",
        commands: ["docker build --progress=plain --target <stage> .", "docker version"],
    },
    {
        id: "docker-copy-missing",
        title: "Docker build source missing",
        category: "docker",
        severity: "error",
        confidence: 0.95,
        pattern: /^(?:#\d+\s+)?(?:ERROR:\s*)?COPY failed:.*(?:file not found|no such file or directory|file does not exist)|\bfailed to (?:calculate checksum|compute cache key)\b[^\r\n]{0,512}\b(?:not found|no such file or directory)\b|\bfailed to solve:[^\r\n]{0,512}\b(?:file not found|no such file or directory|file does not exist)\b/i,
        key: () => "docker-copy-missing",
        supersedes: ["docker-build"],
        explanation: "Docker could not find an input referenced by its build context or COPY instruction.",
        commands: [
            "docker build --progress=plain --target <stage> .",
            "ls -l <path>",
            "cat .dockerignore",
        ],
    },
    {
        id: "docker-build-oom",
        title: "Docker build stage killed (exit 137)",
        category: "docker",
        severity: "error",
        confidence: 0.9,
        pattern: /^(?:#\d+\s+)?(?:ERROR:\s*)?failed to solve:[^\r\n]{0,512}\bexit code:?\s*137\b|\bprocess\s+"[^"\r\n]{1,512}"\s+did not complete successfully:\s*exit code:?\s*137\b|^The command '.{1,512}' returned a non-zero code:\s*137\b|\bexecutor failed running\b[^\r\n]{0,512}\bexit code:?\s*137\b|\bERROR\s+\[[^\]\r\n]{1,120}\]\s+(?:RUN|COPY|ADD)\b[^\r\n]{0,512}\bexit code:?\s*137\b/i,
        key: () => "docker-build-oom",
        supersedes: ["docker-build"],
        explanation: "A Dockerfile step exited with code 137 (SIGKILL). Memory pressure is a common cause, but a manual kill or runner termination can also explain it.",
        commands: ["docker build --progress=plain --target <stage> .", "docker stats --no-stream"],
        warnings: [
            "Raising memory limits can hide leaks; reduce parallel build jobs and check peak usage first.",
        ],
    },
    {
        id: "docker-port",
        title: "Docker port is already allocated",
        category: "docker",
        severity: "error",
        confidence: 0.95,
        pattern: /\bBind for \S+:(\d{1,5}) failed:\s*port is already allocated\b|\bdriver failed programming external connectivity\b[^\r\n]{0,512}\bport is already allocated\b|^Error:.*\bport is already allocated\b|^port is already allocated$/i,
        key: (m) => /\bBind for \S+:(\d{1,5}) failed:/.exec(m.input ?? "")?.[1] || "docker-port",
        explanation: "A published container port is already bound on the host, often by another container or a local service.",
        commands: [
            'docker ps --format "table {{.Names}}\\t{{.Ports}}"',
            "docker compose ps",
            "lsof -i :<port>",
        ],
        warnings: ["Confirm which container or process owns the port before stopping it."],
    },
    {
        id: "pg-connection",
        title: "PostgreSQL connection failed",
        category: "database",
        severity: "error",
        confidence: 0.9,
        pattern: /(?:ECONNREFUSED[^\n]{0,512}:5432|could not connect to server|connection to server at .{0,512} failed|password authentication failed for user|FATAL:\s+(?:database "[^"]+" does not exist|no pg_hba\.conf entry))/i,
        key: () => "x",
        explanation: "The client could not connect or authenticate to PostgreSQL (server down, wrong host/port, credentials, or pg_hba/firewall rules).",
        commands: ["pg_isready -h <host> -p 5432", "psql \"$DATABASE_URL\" -c 'select 1'"],
        warnings: [
            "Never paste real connection strings in shared logs; rotate any credential that leaked.",
        ],
    },
    {
        id: "pg-migration",
        title: "Database migration error",
        category: "database",
        severity: "error",
        confidence: 0.8,
        pattern: /(?:migration[^\n]{0,512}(?:failed|error)|relation "[^"]+" (?:already exists|does not exist)|column "[^"]+" (?:of relation "[^"]+" )?does not exist)/i,
        key: () => "x",
        explanation: "A schema migration failed or the schema is out of sync with what the code expects.",
        commands: ["<tool> migrate status", "psql \"$DATABASE_URL\" -c '\\dt'"],
        warnings: ["Back up before re-running or rolling back migrations on shared databases."],
    },
    {
        id: "git-conflict",
        title: "Git merge conflict",
        category: "git",
        severity: "error",
        confidence: 0.95,
        pattern: /CONFLICT \([^)]+\): Merge conflict in (\S+)|^<{7} \S+/m,
        key: (m) => m[1] || "markers",
        location: (m) => m[1],
        explanation: "Git could not auto-merge; conflicting changes must be resolved manually.",
        commands: [
            "git status",
            "git diff --name-only --diff-filter=U",
            "git merge --abort   # to cancel",
        ],
        warnings: ["Aborting a merge discards the in-progress merge state."],
    },
    {
        id: "dns",
        title: "DNS resolution failure",
        category: "network",
        severity: "error",
        confidence: 0.9,
        pattern: /(?:\bENOTFOUND\b|\bEAI_AGAIN\b|getaddrinfo\s+\w+|Could not resolve host:?)\s*([\w.-]+\.[a-z]{2,})?/i,
        key: (m) => m[1] || "x",
        location: (m) => m[1],
        explanation: "A hostname could not be resolved. Check network, VPN, proxy, or typos in the host.",
        commands: ["nslookup <host>", "curl -v https://<host>"],
    },
    {
        id: "tls",
        title: "TLS / certificate error",
        category: "network",
        severity: "error",
        confidence: 0.85,
        pattern: /(?:UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|CERT_HAS_EXPIRED|certificate verify failed|SSL certificate problem|ERR_TLS_CERT_ALTNAME_INVALID)/i,
        key: () => "x",
        explanation: "The TLS certificate chain could not be verified (corporate proxy, self-signed, expired, or hostname mismatch).",
        commands: ["openssl s_client -connect <host>:443 -servername <host>", "npm config get cafile"],
        warnings: [
            "Do not disable verification (NODE_TLS_REJECT_UNAUTHORIZED=0, strict-ssl=false) permanently.",
        ],
    },
    {
        id: "network-timeout",
        title: "Network connection refused / timeout",
        category: "network",
        severity: "warning",
        confidence: 0.7,
        pattern: /ETIMEDOUT|ECONNRESET|ECONNREFUSED|socket hang up/i,
        key: () => "x",
        supersedes: [],
        explanation: "A network connection was refused, reset, or timed out.",
        commands: ["curl -v <url>", "env | grep -i proxy"],
    },
    {
        id: "tests-failed",
        title: "Test failures",
        category: "tests",
        severity: "error",
        confidence: 0.85,
        pattern: /(?:Tests?:\s+(\d+) failed|\b(\d+) failed[,\s]|FAIL\s+(\S+\.(?:test|spec)\.\w+)|(?<!=)=+ (\d+) failed|AssertionError)/,
        key: (m) => m[3] || "summary",
        location: (m) => m[3],
        explanation: "One or more automated tests failed. Inspect the first failing assertion.",
        commands: ["npx vitest run <file>", "npx jest <file> --verbose", "pytest -x -vv"],
    },
    {
        id: "node-missing-module",
        title: "Node module not found",
        category: "npm",
        severity: "error",
        confidence: 0.9,
        pattern: /(?:Error: )?Cannot find module ['"]([^'"]+)['"]|Module not found: (?:Error: )?Can't resolve ['"]([^'"]+)['"]/,
        key: (m) => m[1] || m[2],
        location: (m) => `module ${m[1] || m[2]}`,
        explanation: "Node or the bundler could not resolve an import. The package is not installed, or a relative path/extension is wrong.",
        commands: ["npm ls <package>", "npm install", "ls node_modules/<package>"],
    },
    {
        id: "eacces",
        title: "Permission denied (EACCES)",
        category: "system",
        severity: "error",
        confidence: 0.85,
        pattern: /EACCES[^\n]*?(?:open|mkdir|scandir|access)?\s*'?([^'\s]*)'?/,
        key: () => "x",
        explanation: "The process lacks permission to read or write a path — often a global npm prefix or a root-owned cache.",
        commands: ["ls -ld <path>", "npm config get prefix", "id"],
        warnings: ["Avoid `sudo npm install`; fix ownership or use a user-level prefix instead."],
    },
    {
        id: "env-missing",
        title: "Missing environment variable",
        category: "system",
        severity: "error",
        confidence: 0.85,
        pattern: /(?:Missing (?:required )?(?:environment|env) variable[:\s]*['"`]?([A-Z][A-Z0-9_]+)|\b([A-Z][A-Z0-9_]{2,}) (?:is not set|is not defined|must be set|is required))/,
        key: (m) => m[1] || m[2],
        location: (m) => `env ${m[1] || m[2]}`,
        explanation: "The program expected a configuration variable that is not set in this shell, .env file or CI secret store.",
        commands: ['printenv | grep -c "^<NAME>="', "cat .env.example"],
    },
    {
        id: "ci-exit",
        title: "CI step failed",
        category: "ci",
        severity: "warning",
        confidence: 0.7,
        pattern: /Process completed with exit code (\d+)|ERROR: Job failed: exit code (\d+)|##\[error\]/,
        key: () => "x",
        explanation: "The CI runner stopped because a step exited non-zero. The real cause is the first error printed before this line.",
        commands: ["npm ci && npm test", "act -j <job>   # run the workflow locally"],
    },
];
exports.MAX_BYTES = 2 * 1024 * 1024;
function validateText(raw) {
    if (raw.length > exports.MAX_BYTES || new TextEncoder().encode(raw).length > exports.MAX_BYTES)
        throw Error("Text exceeds 2 MiB.");
    // eslint-disable-next-line no-control-regex
    if (raw.includes("\0") || /^\uFEFF?PK(?:\x03\x04|\x05\x06|\x07\x08)/.test(raw))
        throw Error("Expected text.");
}
const MAX_EVIDENCE = 3;
function analyze(raw) {
    validateText(raw);
    let truncated = false;
    const normalized = raw.replace(/^\uFEFF/, "").replace(/\r\n?/g, "\n");
    let i = -1;
    for (let n = 0; n < 60000; n++) {
        i = normalized.indexOf("\n", i + 1);
        if (i < 0)
            break;
    }
    if (i >= 0)
        truncated = true;
    const bounded = (i < 0 ? normalized : normalized.slice(0, i))
        .split("\n")
        .map((line) => {
        if (line.length <= 16384)
            return line;
        truncated = true;
        return line.slice(0, 16384);
    })
        .join("\n");
    const { text: sanitized, count: redactions } = redact(stripAnsi(bounded));
    const lines = sanitized.split("\n");
    const map = new Map();
    lines.forEach((line, i) => {
        if (!line.trim())
            return;
        for (const r of RULES) {
            const m = line.match(r.pattern);
            if (!m)
                continue;
            const k = `${r.id}|${r.key ? r.key(m) : line.trim()}`;
            const ev = `L${i + 1}: ${line.trim().slice(0, 300)}`;
            const ex = map.get(k);
            if (ex) {
                ex.occurrences++;
                if (ex.evidence.length < MAX_EVIDENCE)
                    ex.evidence.push(ev);
                continue;
            }
            if (map.size >= 200) {
                truncated = true;
                continue;
            }
            map.set(k, {
                id: k,
                ruleId: r.id,
                title: typeof r.title === "function" ? r.title(m) : r.title,
                category: r.category,
                severity: r.severity,
                confidence: r.confidence,
                evidence: [ev],
                location: r.location?.(m),
                occurrences: 1,
                explanation: r.explanation,
                commands: r.commands,
                warnings: r.warnings ?? [],
            });
        }
    });
    let findings = [...map.values()];
    const present = new Set(findings.map((f) => f.ruleId));
    const dropped = new Set();
    for (const r of RULES)
        if (present.has(r.id))
            r.supersedes?.forEach((s) => dropped.add(s));
    // Specific network/db errors make the generic connection one a cascade.
    if (present.has("pg-connection") || present.has("dns") || present.has("tls"))
        dropped.add("network-timeout");
    if (present.has("npm-eresolve"))
        dropped.add("network-timeout");
    findings = findings.filter((f) => !dropped.has(f.ruleId));
    const sev = { critical: 0, error: 1, warning: 2 };
    findings.sort((a, b) => sev[a.severity] - sev[b.severity] || b.confidence - a.confidence);
    return { sanitized, redactions, findings, lineCount: lines.length, truncated };
}
function compareLogs(before, after) {
    const left = analyze(before), right = analyze(after);
    const a = left.findings, b = right.findings;
    const ka = new Set(a.map((f) => f.id)), kb = new Set(b.map((f) => f.id));
    return {
        truncated: left.truncated || right.truncated,
        introduced: b.filter((f) => !ka.has(f.id)),
        resolved: a.filter((f) => !kb.has(f.id)),
        persisting: b.filter((f) => ka.has(f.id)),
    };
}
// Detailed evidence and deduplication keys belong to the active local view only.
function exportFindings(r) {
    return r.findings.map((f, index) => ({
        ...f,
        id: f.ruleId + "|" + (index + 1),
        location: f.location &&
            /^[\w./\\-]{1,240}:\d{1,9}(?::\d{1,9})?$/.test(f.location) &&
            !f.location.includes("..")
            ? f.location
            : undefined,
        evidence: f.evidence.map((line) => /^L\d+/.exec(line)?.[0] ?? f.ruleId),
    }));
}
function toJSON(r) {
    return JSON.stringify({
        tool: "DevRescue",
        version: 1,
        generatedAt: null,
        truncated: !!r.truncated,
        redactions: r.redactions,
        lineCount: r.lineCount,
        findings: exportFindings(r),
    }, null, 2);
}
function toMarkdown(r) {
    const out = [
        `# DevRescue report`,
        ``,
        `- Lines analyzed: ${r.lineCount}`,
        `- Redactions applied: ${r.redactions}`,
        `- Findings: ${r.findings.length}`,
        ``,
        `> Deterministic pattern-based suggestions. Review every command before running it.`,
        ``,
    ];
    if (r.truncated)
        out.push("Partial report: analysis limits reached.", "");
    for (const f of exportFindings(r)) {
        out.push(`## ${f.title} (${f.severity}, ${Math.round(f.confidence * 100)}% confidence)`, ``, f.explanation, ``);
        if (f.location)
            out.push(`**Location:** \`${f.location}\``, ``);
        out.push(`**Evidence** (${f.occurrences}x):`, "```", ...f.evidence, "```", ``, `**Suggested commands:**`, "```sh", ...f.commands, "```", ``);
        if (f.warnings.length)
            out.push(...f.warnings.map((w) => `> Warning: ${w}`), ``);
    }
    return out.join("\n");
}
