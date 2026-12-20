# Limits and privacy

DevRescue is a deterministic troubleshooting toolkit. Signatures provide evidence and suggestions, not causal certainty, calibrated probability, or a guaranteed repair.

- Logs are bounded to 2 MiB. A traceback may point into a dependency. Comparisons can treat shifted line numbers as new findings.
- Redaction cannot recognize every secret or personal identifier. Review output before sharing or explicitly syncing it. No automatic log upload, model request or command execution occurs.
- Optional history stays in page memory. Clear also resets the checklist and history. Older browser storage, downloaded reports and server copies are separate. Remove any legacy data via browser settings.
- The native hosted interface uses the account API for access, direct GitHub identity, trial and sponsor checks. The API must be configured separately from Pages. The MIT source and dependency-free root CLI remain usable locally without a hosted account.
- Per-user cloud report operations enforce account, CSRF and access checks server-side. The hosted interface's client access screen alone is not a security boundary.
- Cross-site cookies are HttpOnly/Secure/SameSite=None. To support browsers blocking those cookies, a per-user session bearer credential is also kept in memory until reload or sign-out. Same-origin scripts can read it. GitHub OAuth tokens, database credentials and shared secrets never enter the frontend bundle.
- Local analysis has no network dependency after the app loads. Account/sponsor functions call the configured Azure API and the API calls GitHub. Normal hosting asset requests still occur.
- Root `doctor` scans a bounded set of repository files and outputs environment variable names, not their values. Automatic changes are narrowly restricted to an explicitly requested `.env` ignore entry, with validation and backup. Other fixes are suggestions for review.
- The root CLI/Action and newer browser analyzer currently use separate signature engines and can produce different findings. The compiled browser companion is tested separately.
- Azure schemas and host are preserved. This migration does not verify production credentials/network access, apply remote SQL, create a hosting plan, or guarantee GitHub/Azure entitlements.
- Basic in-process rate limiting is not a distributed abuse-prevention system. PostgreSQL connections are bounded by per-request timeouts; size the existing runtime/database for expected traffic.
- There is no revenue, time-saved, uptime or support-SLA guarantee.

## Enforced bounds and export changes

- The root's 20 rules reject NUL, ZIP signatures, invalid UTF-8, more than 60,000 lines or more than 16,384 UTF-16 units on one line. CRLF and CR are normalized. The first 200 groups are retained. A scan may miss later evidence.
- The browser and companion CLI use 21 rules. They reject non-text and logs above 2 MiB. They mark results as partial at truncation of lines, line length or groups using the same numerical limits. Evidence in the local view uses up to three samples per finding with 300 units of text each. The log preview shows at most 65,536 units. Source files accept 256 KiB. Context lines are clipped to 500 units. Redaction can miss unfamiliar formats.
- Reports omit raw lines. Root JSON retains an empty sanitizedLog string. Web JSON uses a null generatedAt and report-local IDs, with line references instead of excerpts. Comparisons still use internal grouping keys. Paths, file locations and metadata can be sensitive.
- Doctor considers at most 500 source files through depth 5, skips source files over 256 KiB and rejects more than 20,000 directory entries or oversized configuration files. Manifest nesting is capped at 64. Use paths without parent segments or links. The backup is local and may contain private data.
- Request bodies accept 96 KiB and JSON depth 32. Sync accepts 64 KiB of UTF-8 JSON and up to 50 findings. The client sends line references without source paths. GitHub responses have a 10 second deadline and limits of 64 KiB for OAuth and 512 KiB for API calls. The browser uses 25 seconds and 256 KiB per response, or 8 MiB for the report list. Redirects on these fetches are disabled.
