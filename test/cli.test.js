import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {analyze, limitReport, markdown} from '../src/engine.js';

function cli(args, input, env = {}) {
  return spawnSync(process.execPath, [resolve('bin/devrescue.js'), ...args], {
    input, encoding: 'utf8', timeout: 5000,
    env: {...process.env, GITHUB_STEP_SUMMARY: '', DEVRESCUE_ACTION_PATH: '', ...env},
  });
}
const log = 'EADDRINUSE\nEADDRINUSE\nENOSPC\nOOMKilled\n';

test('--top keeps highest-occurrence groups and counts the hidden ones', () => {
  const limited = limitReport(analyze(log), 2);
  assert.deepEqual(limited.findings.map(f => f.id), ['port', 'disk']);
  assert.equal(limited.hiddenFindings, 1);
  assert.match(markdown(limited), /1 more grouped finding\(s\) hidden by --top/);
  assert.throws(() => limitReport(analyze(log), 0), /positive integer/);
});

test('CLI --top <N> and --top=<N> limit output; invalid values exit 2', () => {
  const run = cli(['analyze', '-', '--top', '1'], log);
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /Port is already occupied/);
  assert.doesNotMatch(run.stdout, /Disk space/);
  assert.match(run.stdout, /2 more grouped finding/);
  const json = cli(['analyze', '-', '--top=2', '--json'], log);
  assert.equal(JSON.parse(json.stdout).hiddenFindings, 1);
  for (const bad of [['--top', '0'], ['--top', '-1'], ['--top', 'two'], ['--top'], ['--top', '1', '--top', '2']]) {
    assert.equal(cli(['analyze', '-', ...bad], log).status, 2, bad.join(' '));
  }
});

test('--redact masks secrets and emails in text, Markdown, JSON, SARIF, summaries and --output', t => {
  // Synthetic secrets are assembled at runtime from explicit placeholder text,
  // so the repository never stores a literal credential-shaped string.
  const fakeSecret = (prefix, placeholder, length) =>
    prefix + placeholder.replace(/_/g, 'X').padEnd(length, 'X').slice(0, length);
  // The Google-style key ends with '-' so its path boundary is non-word on both sides.
  const googleKey = fakeSecret('AIza', 'YOUR_GOOGLE_API_KEY', 34) + '-';
  const openaiKey = fakeSecret('sk-proj-', 'YOUR_OPENAI_API_KEY', 24);
  const slackKey = fakeSecret('xoxb-', 'YOUR_SLACK_BOT_TOKEN', 20);
  const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const log = [
    `src/alice@example.com/${googleKey}/${openaiKey}/app.ts(45,7): error TS2322: mismatch`,
    `src/cache-${slackKey}/app.go:3:4: undefined: x`,
  ].join('\n');
  const secrets = new RegExp(['alice@example\\.com', 'alice%40example\\.com', escapeRe(googleKey), escapeRe(openaiKey), escapeRe(slackKey)].join('|'));
  // Without --redact the existing report still contains the fake values.
  for (const args of [[], ['--markdown'], ['--json'], ['--format', 'sarif']]) {
    const plain = cli(['analyze', '-', ...args], log).stdout;
    assert.ok(plain.includes(googleKey), args.join(' '));
    assert.ok(plain.includes(openaiKey), args.join(' '));
    assert.ok(plain.includes(slackKey), args.join(' '));
  }
  assert.match(cli(['analyze', '-', '--json'], log).stdout, /alice@example\.com/);
  // The hyphen before the Slack-style key is the only sensitive value in this path,
  // so SARIF keeps the location and its URI would expose a missed match.
  const plainSarif = JSON.parse(cli(['analyze', '-', '--format', 'sarif'], log).stdout).runs[0].results;
  assert.equal(plainSarif[1].locations[0].physicalLocation.artifactLocation.uri,
    `src/cache-${slackKey}/app.go`);
  const dir = mkdtempSync(join(tmpdir(), 'devrescue-redact-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const summary = join(dir, 'summary.md');
  for (const args of [[], ['--markdown'], ['--json'], ['--format', 'sarif']]) {
    const run = cli(['analyze', '-', '--redact', ...args], log, {GITHUB_STEP_SUMMARY: summary});
    assert.equal(run.status, 0, run.stderr);
    assert.doesNotMatch(run.stdout, secrets, args.join(' '));
    if (args.length === 0 || args.includes('--markdown')) {
      assert.doesNotMatch(run.stdout, /alice/, args.join(' '));
      assert.match(run.stdout, /REDACTED&#95;EMAIL/, args.join(' '));
      assert.match(run.stdout, /REDACTED&#95;API&#95;KEY/, args.join(' '));
    }
    if (args.includes('--json')) {
      assert.deepEqual(JSON.parse(run.stdout).findings.map(f => f.location.file), [
        'src/[REDACTED_EMAIL]/[REDACTED_API_KEY]/[REDACTED_API_KEY]/app.ts',
        'src/cache-[REDACTED_API_KEY]/app.go',
      ]);
    }
    if (args.includes('sarif')) {
      const parsed = JSON.parse(run.stdout);
      assert.equal(parsed.version, '2.1.0');
      assert.deepEqual(parsed.runs[0].results.map(r => r.ruleId), ['typescript', 'go-build']);
    }
  }
  const summaryText = readFileSync(summary, 'utf8');
  assert.doesNotMatch(summaryText, new RegExp(['alice', escapeRe(openaiKey), escapeRe(googleKey), escapeRe(slackKey)].join('|')));
  assert.match(summaryText, /REDACTED&#95;EMAIL/);
  const out = join(dir, 'reports', 'redacted.json');
  const written = cli(['analyze', '-', '--redact', '--json', '--output', out], log);
  assert.equal(written.status, 0, written.stderr);
  assert.doesNotMatch(readFileSync(out, 'utf8'), secrets);
  assert.match(readFileSync(out, 'utf8'), /REDACTED_EMAIL/);
  assert.equal(readFileSync(out, 'utf8'), cli(['analyze', '-', '--redact', '--json'], log).stdout);
  // Flag combinations and errors match the other format flags.
  assert.equal(cli(['analyze', '-', '--redact', '--redact'], log).status, 2);
  assert.equal(cli(['analyze', '-', '--redact', '--json', '--format', 'sarif'], log).status, 2);
  assert.match(cli(['--help'], '').stdout, /--redact/);
  // A report without sensitive data is identical with and without --redact.
  for (const format of [['--json'], ['--markdown'], ['--format', 'sarif'], []]) {
    assert.equal(
      cli(['analyze', 'examples/build.log', ...format, '--redact'], undefined).stdout,
      cli(['analyze', 'examples/build.log', ...format], undefined).stdout,
      format.join(' '),
    );
  }
});

test('--no-color and NO_COLOR keep output free of ANSI escapes from the input log', () => {
  const colored = '\x1b[31mEADDRINUSE\x1b[0m\n\x1b]8;;https://example.com\x07link\x1b]8;;\x07 ENOSPC\n';
  for (const [args, env] of [
    [['analyze', '-', '--no-color'], {}],
    [['analyze', '-'], {NO_COLOR: '1'}],
    [['analyze', '-'], {}],
  ]) {
    const run = cli(args, colored, env);
    assert.equal(run.status, 0, run.stderr);
    assert.ok(!run.stdout.includes('\x1b'), JSON.stringify(args));
    assert.match(run.stdout, /Port is already occupied/);
  }
  assert.equal(cli(['analyze', '-', '--no-color', '--no-color'], log).status, 2);
  const compared = cli(['compare', '-', '-', '--no-color'], colored);
  assert.equal(compared.status, 2); // two stdin inputs stay invalid, flag or not
  assert.match(cli(['--help'], '').stdout, /--no-color/);
});

test('piped stdin works with no file, -, --stdin, and bare devrescue', () => {
  for (const args of [
    ['analyze'], ['analyze', '-'], ['analyze', '--stdin'], ['analyze', '-', '--stdin'],
    [], ['-'], ['--stdin'],
  ]) {
    const run = cli(args, log);
    assert.equal(run.status, 0, `${args.join(' ') || '(bare)'}: ${run.stderr}`);
    assert.match(run.stdout, /Port is already occupied/, args.join(' '));
  }
  const json = cli(['analyze', '--stdin', '--json'], log);
  assert.equal(json.status, 0, json.stderr);
  assert.equal(JSON.parse(json.stdout).findings[0].id, 'port');
});

test('--stdin rejects a log file and duplicate flags; help documents piping', () => {
  assert.equal(cli(['analyze', 'examples/build.log', '--stdin'], log).status, 2);
  assert.equal(cli(['analyze', '--stdin', '--stdin'], log).status, 2);
  const help = cli(['--help'], '');
  assert.equal(help.status, 0);
  assert.match(help.stdout, /analyze \[log\|-\] \[--stdin\]/);
  assert.match(help.stdout, /npm test 2>&1 \| devrescue/);
  assert.equal(cli([], '').stdout, help.stdout);
});

test('--exit-on-error exits 1 when a failure signature matched and 0 otherwise', () => {
  const failing = cli(['analyze', '-', '--exit-on-error'], log);
  assert.equal(failing.status, 1, failing.stderr);
  assert.match(failing.stdout, /Port is already occupied/);
  for (const clean of ['', 'Build succeeded in 4.2s\nAll 12 tests passed\n']) {
    const run = cli(['analyze', '-', '--exit-on-error'], clean);
    assert.equal(run.status, 0, `${JSON.stringify(clean)}: ${run.stderr}`);
  }
  // The alias writes the same report as --fail-on-findings and rejects repeats.
  assert.equal(cli(['analyze', '-', '--exit-on-error', '--json'], log).stdout,
    cli(['analyze', '-', '--fail-on-findings', '--json'], log).stdout);
  assert.equal(cli(['analyze', '--stdin', '--exit-on-error'], log).status, 1);
  assert.equal(cli(['analyze', '-', '--exit-on-error', '--exit-on-error'], log).status, 2);
  assert.match(cli(['--help'], '').stdout, /--exit-on-error/);
});

test('--output writes the report it would print, creating parent directories', t => {
  const dir = mkdtempSync(join(tmpdir(), 'devrescue-output-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  for (const format of [[], ['--json'], ['--format', 'sarif']]) {
    const file = join(dir, 'nested', format.join('') || 'markdown', 'report');
    const run = cli(['analyze', '-', ...format, '--output', file], log);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.stdout, '');
    assert.equal(run.stderr, `DevRescue: report written to ${file}\n`);
    assert.equal(readFileSync(file, 'utf8'), cli(['analyze', '-', ...format], log).stdout);
  }
  const old = join(dir, 'old.md');
  writeFileSync(old, 'existing report');
  assert.equal(cli(['analyze', '-', '--output', old], log).status, 2);
  assert.equal(readFileSync(old, 'utf8'), 'existing report');

  const threshold = join(dir, 'threshold.md');
  const run = cli(['analyze', '-', '--output', threshold, '--fail-on-findings'], log);
  assert.equal(run.status, 1, run.stderr);
  assert.equal(readFileSync(threshold, 'utf8'), cli(['analyze', '-'], log).stdout);
});

test('--output refuses links, the input log and unsafe paths without writing', t => {
  const dir = mkdtempSync(join(tmpdir(), 'devrescue-output-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const kept = join(dir, 'kept.md'), source = join(dir, 'build.log');
  writeFileSync(kept, 'kept\n');
  writeFileSync(source, log);
  linkSync(kept, join(dir, 'hard.md'));
  const bad = [
    [source, '--output', source], ['-', '--output', join(dir, 'hard.md')],
    ['-', '--output', `${dir}/new/`], ['-', '--output', `${dir}/new/../up.md`], ['-', '--output='],
    ['-', '--output'], ['-', '--output', join(dir, 'a.md'), '--output', join(dir, 'b.md')],
  ];
  if (process.platform !== 'win32') { // symlink privileges vary on Windows
    symlinkSync(kept, join(dir, 'link.md'));
    symlinkSync(dir, join(dir, 'link'));
    bad.push(['-', '--output', join(dir, 'link.md')], ['-', '--output', join(dir, 'link', 'new', 'report.md')]);
  }
  for (const args of bad) {
    const run = cli(['analyze', ...args], log);
    assert.equal(run.status, 2, args.join(' '));
    assert.equal(run.stdout, '', args.join(' '));
  }
  assert.equal(readFileSync(kept, 'utf8'), 'kept\n');
  assert.equal(readFileSync(source, 'utf8'), log);
  for (const name of ['new', 'up.md', 'a.md', 'b.md']) assert.ok(!existsSync(join(dir, name)), name);
});

test('the Action keeps --output inside GITHUB_WORKSPACE', t => {
  const dir = mkdtempSync(join(tmpdir(), 'devrescue-output-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const workspace = join(dir, 'workspace');
  mkdirSync(workspace);
  writeFileSync(join(workspace, 'build.log'), log);
  const env = {DEVRESCUE_ACTION_PATH: process.cwd(), GITHUB_WORKSPACE: workspace};
  const run = cli(['analyze', 'build.log', '--output', 'reports/devrescue.md'], undefined, env);
  assert.equal(run.status, 0, run.stderr);
  assert.match(readFileSync(join(workspace, 'reports', 'devrescue.md'), 'utf8'), /Port is already occupied/);
  for (const output of ['../outside.md', join(dir, 'outside.md'), 'build.log'])
    assert.equal(cli(['analyze', 'build.log', '--output', output], undefined, env).status, 2, output);
  assert.ok(!existsSync(join(dir, 'outside.md')));
  assert.equal(readFileSync(join(workspace, 'build.log'), 'utf8'), log);
});

test('--summary-only prints a single line with total findings, unique signatures and top category', () => {
  const failing = cli(['analyze', '-', '--summary-only'], log);
  assert.equal(failing.status, 0, failing.stderr);
  assert.equal(failing.stdout, 'DevRescue: 4 findings (3 signatures) · top category: environment\n');

  const clean = cli(['analyze', '-', '--summary-only'], 'All checks passed.\n');
  assert.equal(clean.status, 0, clean.stderr);
  assert.equal(clean.stdout, 'DevRescue: 0 findings (0 signatures) · top category: none\n');

  const thresholdFail = cli(['analyze', '-', '--summary-only', '--fail-on-findings'], log);
  assert.equal(thresholdFail.status, 1, thresholdFail.stderr);
  assert.equal(thresholdFail.stdout, failing.stdout);

  const thresholdClean = cli(['analyze', '-', '--summary-only', '--fail-on-findings'], 'All checks passed.\n');
  assert.equal(thresholdClean.status, 0, thresholdClean.stderr);

  for (const bad of [
    ['--summary-only', '--json'],
    ['--summary-only', '--markdown'],
    ['--summary-only', '--format', 'sarif'],
    ['--summary-only', '--summary-only'],
  ]) {
    assert.equal(cli(['analyze', '-', ...bad], log).status, 2, bad.join(' '));
  }
  assert.match(cli(['--help'], '').stdout, /--summary-only/);
});
