import {test} from 'node:test';
import assert from 'node:assert/strict';
import {analyze,sanitize,redact,compare,markdown,junit,sarif,MAX_BYTES,rules} from '../src/engine.js';
test('deduplicates exact compiler locations and groups one code per file',()=>{
 const r=analyze('src/api.ts(45,7): error TS2322: mismatch\nsrc/api.ts(45,7): error TS2322: mismatch\nsrc/api.ts:46:2 error TS2322: mismatch');
 assert.equal(r.findings.length,1);assert.equal(r.findings[0].occurrences,3);assert.deepEqual(r.findings[0].location,{file:'src/api.ts',line:45,column:7});
 const other=analyze('src/api.ts(45,7): error TS2322: mismatch\nsrc/other.ts(45,7): error TS2322: mismatch');
 assert.equal(other.findings.length,2);
});
test('Python traceback uses last frame without false DNS matches',()=>{
 const r=analyze('Traceback (most recent call last):\n  File "main.py", line 12, in <module>\nModuleNotFoundError: No module named \'requests\'');
 assert.equal(r.findings.length,1);assert.equal(r.findings[0].location.line,12);
});
test('secrets are removed before diagnostics and exports',()=>{
 const raw='password="super-secret"\nAuthorization: Bearer abc123\npostgresql://admin:pass@private/db\nghp_abc123\n\x1b[31mEADDRINUSE\x1b[0m';
 const clean=sanitize(raw);for(const secret of ['super-secret','abc123','admin:pass','\x1b'])assert.ok(!clean.includes(secret));
 assert.equal(analyze(raw).findings[0].id,'port');
});
// Synthetic credentials are assembled at runtime from explicit placeholder text,
// so the repository never stores a literal credential-shaped string.
const fakeSecret = (prefix, placeholder, length) =>
  prefix + placeholder.replace(/_/g, 'X').padEnd(length, 'X').slice(0, length);
const fixture = {
  jwt: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NSJ9', 'c2lnbmF0dXJl'].join('.'),
  google: fakeSecret('AIza', 'YOUR_GOOGLE_API_KEY', 34) + '-', // ends with a hyphen
  googlePlain: fakeSecret('AIza', 'YOUR_GOOGLE_API_KEY', 35),
  github: fakeSecret('ghp_', 'YOUR_GITHUB_TOKEN', 36),
  githubPat: fakeSecret('github_pat_', 'YOUR_GITHUB_PAT', 30),
  aws: fakeSecret('AKIA', 'YOUR_AWS_ACCESS_KEY', 16),
  openai: fakeSecret('sk-proj-', 'YOUR_OPENAI_API_KEY', 24),
  openaiShort: fakeSecret('sk-', 'YOUR_OPENAI_API_KEY', 24),
  stripe: fakeSecret('sk_live_', 'YOUR_STRIPE_KEY', 16),
  slack: fakeSecret('xoxb-', 'YOUR_SLACK_BOT_TOKEN', 20),
  npm: fakeSecret('npm_', 'YOUR_NPM_TOKEN', 36),
};

test('redact masks bearer tokens, API keys, passwords and emails with synthetic fixtures',()=>{
 // The Google-style key ends with a hyphen, followed by '/' or end of string.
 const google=fixture.google;
 const raw=[
  'Authorization: Bearer '+fixture.jwt,
  'proxy header Bearer synthetic-bearer-token',
  fixture.github,
  fixture.githubPat,
  fixture.aws,
  fixture.openai,
  fixture.openaiShort,
  fixture.stripe,
  fixture.openai+'/app',
  fixture.googlePlain,
  'key ending with a hyphen '+google,
  'path src/'+google+'/app.ts',
  'path src/cache-'+google+'/app.ts',
  'proj src/cache-'+fixture.openai+'/app.ts',
  fixture.slack,
  fixture.slack+'-/app',
  'src/cache-'+fixture.slack+'/app.go',
  fixture.npm,
  'api_key=synthetic-api-value',
  'password: "synthetic-password"',
  'postgres://admin:synthetic-db-pass@db.internal/app',
  '--password synthetic-cli-token',
  'reach alice@example.com or bob.smith+ops@sub.example.co.uk',
 ].join('\n');
 const masked=redact(raw);
 for(const secret of [
  fixture.jwt.slice(0,10),'synthetic-bearer-token',fixture.github.slice(0,10),fixture.githubPat.slice(0,15),fixture.aws,
  fixture.openai.slice(0,10),fixture.openaiShort,fixture.stripe.slice(0,12),fixture.google.slice(0,8),
  fixture.slack.slice(0,12),
  fixture.npm.slice(0,10),'synthetic-api-value','synthetic-password','synthetic-db-pass','synthetic-cli-token',
  'alice@example.com','bob.smith+ops@sub.example.co.uk','admin:synthetic-db-pass',google,
 ]) assert.ok(!masked.includes(secret),secret);
 assert.match(masked,/path src\/\[REDACTED_API_KEY\]\/app\.ts/);
 assert.match(masked,/path src\/cache-\[REDACTED_API_KEY\]\/app\.ts/);
 assert.match(masked,/proj src\/cache-\[REDACTED_API_KEY\]\/app\.ts/);
 assert.match(masked,/^src\/cache-\[REDACTED_API_KEY\]\/app\.go$/m);
 assert.match(masked,/^\[REDACTED_API_KEY\]\/app$/m);
 assert.match(masked,/Authorization: \[REDACTED\]/);
 assert.match(masked,/Bearer \[REDACTED_TOKEN\]/);
 assert.match(masked,/api_key=\[REDACTED_API_KEY\]/);
 assert.match(masked,/password: "\[REDACTED_PASSWORD\]"/);
 assert.match(masked,/postgres:\/\/admin:\[REDACTED_PASSWORD\]@db\.internal\/app/);
 assert.match(masked,/--password \[REDACTED\]/);
 assert.equal(redact(masked),masked);
 assert.deepEqual(redact({note:'mail alice@example.com',count:2,steps:['--password synthetic']}),
  {note:'mail [REDACTED_EMAIL]',count:2,steps:['--password [REDACTED]']});
});
test('redact masks complete quoted password and token values and keeps neighboring fields',()=>{
 const raw=[
  '--password "demo value with, punctuation!" --verbose',
  "--token='another demo; value?' --safe keep-me",
  '--api-key="multi word key!" --next harmless',
  'password: "demo value, with punctuation!" trailing=ok',
  "passwd='single quoted; secret value' after=kept",
  '"password": "json demo value!", "harmless": "keep-this"',
  'api_key: "multi word api key!" following=kept',
  'token="quoted token value" ok=1',
  'password: "it\'s a demo, value!" after=kept',
 ].join('\n');
 const masked=redact(raw);
 for(const secret of ['demo value','punctuation!','another demo','single quoted','json demo value!','multi word api key!','quoted token value',"it's a demo"])
  assert.ok(!masked.includes(secret),secret);
 for(const kept of ['--verbose','--safe keep-me','--next harmless','trailing=ok','after=kept','"harmless": "keep-this"','following=kept','ok=1'])
  assert.ok(masked.includes(kept),kept);
 assert.match(masked,/--password "\[REDACTED\]" --verbose/);
 assert.match(masked,/--token='\[REDACTED\]' --safe keep-me/);
 assert.match(masked,/--api-key="\[REDACTED\]" --next harmless/);
 assert.match(masked,/password: "\[REDACTED_PASSWORD\]" trailing=ok/);
 assert.match(masked,/passwd='\[REDACTED_PASSWORD\]' after=kept/);
 assert.match(masked,/"password": "\[REDACTED_PASSWORD\]", "harmless": "keep-this"/);
 assert.match(masked,/api_key: "\[REDACTED_API_KEY\]" following=kept/);
 assert.match(masked,/token="\[REDACTED\]" ok=1/);
 assert.match(masked,/password: "\[REDACTED_PASSWORD\]" after=kept/);
 assert.equal(redact(masked),masked);
});
test('redact masks unterminated quoted values and escaped delimiters up to the line boundary',()=>{
 const raw=[
  'password: "demosecret',
  'next=line-kept',
  "--token 'tokensecret",
  'safe=ok',
  '"password": "jsonsecret',
  'after=kept',
  'password: "escape \\"quoted\\" value" trailing=ok',
  '--password "argsecret \\"quoted\\" value" --after kept',
  'token="backslash \\\\ value" ok=1',
  'password: "trailing backslash \\',
  'last=kept',
 ].join('\n');
 const masked=redact(raw);
 for(const secret of ['demosecret','tokensecret','jsonsecret','escape','quoted','argsecret','backslash','trailing backslash'])
  assert.ok(!masked.includes(secret),secret);
 for(const kept of ['next=line-kept','safe=ok','after=kept','trailing=ok','--after kept','ok=1','last=kept'])
  assert.ok(masked.includes(kept),kept);
 assert.match(masked,/^password: "\[REDACTED_PASSWORD\]\nnext=line-kept$/m);
 assert.match(masked,/^--token '\[REDACTED\]\nsafe=ok$/m);
 assert.match(masked,/^"password": "\[REDACTED_PASSWORD\]\nafter=kept$/m);
 assert.match(masked,/^password: "\[REDACTED_PASSWORD\]" trailing=ok$/m);
 assert.match(masked,/^--password "\[REDACTED\]" --after kept$/m);
 assert.match(masked,/^token="\[REDACTED\]" ok=1$/m);
 assert.match(masked,/^password: "\[REDACTED_PASSWORD\]\nlast=kept$/m);
 assert.equal(redact(masked),masked);
});
test('redact leaves lookalike versions, scoped packages and plain text unchanged',()=>{
 const safe=[
  'added 42 packages, npm@10.9.3',
  'node_modules/@types/node version 22.5.0',
  'user@localhost and @scope/package',
  'sk-learn-to-rank-pipeline is not a key',
  'AKIA is a prefix and sk- is not a key',
  'password: ',
  'https://example.com/docs?tab=usage',
  'sku-1234567890123456789012345',
  'src/api.ts(45,7): error TS2322: mismatch',
 ].join('\n');
 assert.equal(redact(safe),safe);
 assert.equal(redact(''),'');
 assert.equal(redact('plain text'),'plain text');
});
test('groups missing includes across compilers and keeps other diagnostics separate',()=>{
 const input=readFileSync(new URL('./fixtures/cpp.txt',import.meta.url),'utf8');
 const {findings}=analyze(input);
 assert.equal(findings.length,3);
 assert.equal(findings[0].occurrences,2);
 assert.deepEqual(findings[0].location,{file:'src/a.cpp',line:5,column:10});
 assert.equal(compare(analyze(input.split('\n')[0]),analyze(input.split('\n')[1])).recurring.length,1);
 assert.equal(analyze('src/a.c:1:2: warning: ignored\napp.py:1:2: error: missing').recognized,false);
});

test('database diagnostics distinguish unique violations and deadlocks from migration and connection failures',()=>{
 const logs=[
  ['Error: connect ECONNREFUSED 127.0.0.1:5432','db-connect'],
  ['Error: connect ECONNREFUSED 127.0.0.1:3306','db-connect'],
  ['ERROR: relation "demo_items" does not exist','db-migration'],
  ['FATAL: password authentication failed for user "app"','db-auth'],
  ["ERROR 1045 (28000): Access denied for user 'app'@'10.0.0.7' (using password: YES)",'db-auth'],
  ['SqliteError: SQLITE_BUSY: database is locked','db-locked'],
  ['ERROR: duplicate key value violates unique constraint "demo_items_pkey"','db-unique'],
  ['ERROR: deadlock detected','db-deadlock'],
 ];
 for(const [line,id] of logs) {
  const finding=analyze(line).findings;
  assert.deepEqual(finding.map(f=>f.id),[id],line);
  assert.equal(finding[0].category,'database');
  // A host and port are not a source location, and no credential leaks into the report.
  assert.equal(finding[0].location,null,line);
  assert.doesNotMatch(JSON.stringify(finding),/demo_items|10\.0\.0\.7|app'|127\.0\.0\.1/);
 }
 // Repeated connection retries and schema errors collapse into one item each.
 const retries=analyze([
  '2024-05-01T10:00:00.123Z Error: connect ECONNREFUSED 127.0.0.1:5432',
  '2024-05-01T10:00:01.456Z Error: connect ECONNREFUSED 127.0.0.1:5432',
  '2024-05-01T10:00:02.789Z Error: connect ECONNREFUSED 127.0.0.1:5432',
 ].join('\n')).findings;
 assert.deepEqual(retries.map(f=>[f.id,f.occurrences]),[['db-connect',3]]);
 const schema=analyze(['ERROR: relation "a" does not exist','ERROR: relation "b" does not exist'].join('\n')).findings;
 assert.deepEqual(schema.map(f=>[f.id,f.occurrences]),[['db-migration',2]]);
 const repeated=analyze([logs[6][0],logs[7][0],logs[6][0]].join('\n')).findings;
 assert.deepEqual(repeated.map(f=>[f.id,f.occurrences]),[['db-unique',2],['db-deadlock',1]]);
 for(const line of ['INFO: deadlock detection enabled','INFO: duplicate key check passed','INFO: listening on 127.0.0.1:5432','INFO: migration finished without a lock timeout']) {
  assert.equal(analyze(line).recognized,false,line);
 }
});

test('network, DNS and certificate signatures report their own diagnostic hint',()=>{
 const cases=[
  ['Error: connect ECONNREFUSED 127.0.0.1:3000','net-connect'],
  ['Error: connect ETIMEDOUT 203.0.113.7:443','net-timeout'],
  ['getaddrinfo ENOTFOUND registry.example.invalid','dns'],
  ["Error: self-signed certificate\n  code: 'SELF_SIGNED_CERT_IN_CHAIN'",'tls'],
  ["Error: unable to verify the first certificate\n  code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'",'tls'],
  ['Error: certificate has expired\n  code: \'CERT_HAS_EXPIRED\'','tls'],
 ];
 for(const [log,id] of cases) {
  const finding=analyze(log).findings;
  assert.deepEqual(finding.map(f=>f.id),[id],log);
  assert.equal(finding[0].category,'network');
  assert.ok(finding[0].cause.length>0&&finding[0].steps.length>0,id);
 }
 assert.notEqual(analyze(cases[0][0]).findings[0].cause,analyze(cases[1][0]).findings[0].cause);
 // A refused PostgreSQL connection keeps its database diagnosis.
 assert.deepEqual(analyze('Error: connect ECONNREFUSED 127.0.0.1:5432').findings.map(f=>f.id),['db-connect']);
 for(const line of ['INFO: connection refused counter 0','INFO: timeout setting applied']) {
  assert.equal(analyze(line).recognized,false,line);
 }
});
test('all supported rule families have executable fixtures',()=>{
 const samples=['npm error ERESOLVE','ERR_PNPM_OUTDATED_LOCKFILE','YN0028: The lockfile would have been modified','npm ci requires lock sync','Missing script: test','Cannot find module x','ModuleNotFoundError: No module named x','ImportError: cannot import name x','error TS1234: x','EADDRINUSE','ENOSPC','OOMKilled','EACCES','Cannot connect to the Docker daemon','exec format error','ERROR [builder 4/6] RUN npm ci','Bind for 0.0.0.0:8080 failed: port is already allocated','password authentication failed','relation "foo" does not exist','ECONNREFUSED 5432','duplicate key value violates unique constraint','deadlock detected','SQLITE_BUSY: database is locked','ENOTFOUND','CERT_HAS_EXPIRED','ECONNREFUSED 127.0.0.1:3000','ETIMEDOUT','CONFLICT (content)','FAILED tests/test_x.py::test_y - assert 1 == 2','FAIL test'];
 samples.push('src/main.cc:5:1: error: expected expression');
 samples.push('main.go:4:9: undefined: value', '--- FAIL: TestTotal', 'panic: runtime error: index out of range', 'WARNING: DATA RACE\nRead at 0x00c00001c0b8 by goroutine 7:', '│ Error: Missing required argument');
 samples.push('error[E0308]: mismatched types\n --> src/main.rs:4:18', "thread 'main' panicked at src/main.rs:2:5:");
 samples.push('error: linker `cc` not found', 'error: failed to run custom build command for `a v0.1.0`', 'error: no matching package named `a` found',
  'error: the lock file /app/Cargo.lock needs to be updated but --locked was passed to prevent this', 'error: unclosed table, expected `]`\n --> Cargo.toml:5:14');
 samples.push('Program.cs(5,31): error CS1002: ; expected', '  Failed App.Tests.Total [1 ms]');
 samples.push('src/App.tsx:12:5: ERROR: Expected identifier');
 samples.push('  ● cart › adds items');
 samples.push('Main.java:3: error: cannot find symbol', '   > Could not find com.example:lib:1.0.', 'FAILURE: Build failed with an exception.');
 samples.push('Error: template: shop/templates/a.yaml:3:9: executing "x"', 'error: error validating "a.yaml": error validating data: x');
 samples.push('  File "a.py", line 2, in f\nKeyError: 1', '  File "a.py", line 2\nSyntaxError: invalid syntax',
  '  File "a.py", line 2\nIndentationError: unexpected indent', 'error: externally-managed-environment');
 samples.push('Error [ERR_REQUIRE_ESM]: require() of ES Module x not supported.', 'UnhandledPromiseRejection: This error originated in a promise', '/app/a.js:1\nthrow error;\n^\n\nTypeError: x');
 assert.equal(samples.length,rules.length);samples.forEach((s,i)=>assert.ok(analyze(s).findings.some(f=>f.id===rules[i].id),rules[i].id));
});
test('unknown logs are not claimed healthy and oversized logs fail',()=>{
 assert.equal(analyze('Something unexpected happened').recognized,false);assert.throws(()=>analyze('x'.repeat(MAX_BYTES+1)),/2 MiB/);
});
test('comparison identifies added, absent and recurring signatures',()=>{
 const r=compare(analyze('EADDRINUSE\nENOSPC'),analyze('EADDRINUSE\nOOMKilled'));
 assert.equal(r.added[0].id,'memory');assert.equal(r.resolved[0].id,'disk');assert.equal(r.recurring[0].id,'port');
});

import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
function cli(args, input, env={}) {
  return spawnSync(process.execPath, [resolve('bin/devrescue.js'), ...args], {
    input, encoding:'utf8', timeout:5000,
    env:{...process.env, GITHUB_STEP_SUMMARY:'', DEVRESCUE_ACTION_PATH:'', ...env}
  });
}
for (const [a,b] of [['src/ação.ts','src/conexão.ts'],['src/[id].ts','src/[name].ts']]) {
  test(`TS2322: compare ${a} and ${b} privately at the same position`,t=>{
    const line = file => file+'(8,2): error TS2322: mismatch';
    const result=analyze([line(a),line(b),line(a)].join('\n'));
    assert.deepEqual(result.findings.map(f=>f.occurrences),[2,1]);
    assert.ok(result.findings.every(f=>f.location.file==='[path omitted]'));
    const before=analyze(line(a)), after=analyze(line(b));
    const diff=compare(before,after);
    assert.deepEqual([diff.added.length,diff.resolved.length,diff.recurring.length],[1,1,0]);
    assert.equal(compare(before,analyze(line(a))).recurring.length,1);
    assert.throws(()=>compare(JSON.parse(JSON.stringify(before)),after),/original logs/);
    const dir=mkdtempSync(join(tmpdir(),'devrescue-compare-'));
    t.after(()=>rmSync(dir,{recursive:true,force:true}));
    const paths=[join(dir,'before.log'),join(dir,'after.log')];
    writeFileSync(paths[0],line(a));writeFileSync(paths[1],line(b));
    const run=cli(['compare',...paths]);
    assert.equal(run.status,0,run.stderr);
    assert.deepEqual(JSON.parse(run.stdout),diff);
    for(const output of [run.stdout,JSON.stringify(result),markdown(result)])
      for(const file of [a,b])assert.ok(!output.includes(file));
  });
}
test('rejects binary, invalid UTF-8 and excessive input before matching',()=>{
  for (const text of ['a\0','PK\x03\x04', '\n'.repeat(60000), 'x'.repeat(16385)])
    assert.throws(()=>analyze(text));
  assert.equal(analyze('\n'.repeat(59999)).totalLines,60000);
  assert.equal(analyze('x'.repeat(16384)).recognized,false);
  assert.equal(analyze(('x'.repeat(16383)+'\n').repeat(128)).recognized,false);
  assert.equal(analyze(Array.from({length:250},(_,i)=>'a.ts:'+i+' ENOSPC').join('\n')).findings.length,200);
  for (const input of [Buffer.from([255]),Buffer.alloc(MAX_BYTES+1)]) {
    const r=cli(['analyze','-'],input);
    assert.equal(r.status,2);assert.equal(r.stdout,'');
  }
  assert.equal(cli(['analyze','-'],'relation '.repeat(1800)).status,0);
});
test('local JSON, Markdown, errors and summary contain no log excerpts or runner commands',()=>{
  const dir=mkdtempSync(join(tmpdir(),'devrescue-cli-'));
  try {
    const summary=join(dir,'summary');
    const log='ENOSPC private-sentinel <script>javascript: \x60\x60\x60\n- [x] forged\nAuthorization: Basic private-sentinel\nENV_NAME=private-sentinel\n    at internal.js:812:3\n::warning::private-sentinel\n-----BEGIN PRIVATE'+' KEY-----\nprivate-sentinel';
    const result=cli(['analyze','-','--json','--fail-on-findings'],log,{GITHUB_STEP_SUMMARY:summary});
    assert.equal(result.status,1);
    assert.equal(JSON.parse(result.stdout).sanitizedLog,'');
    assert.equal(result.stdout,cli(['analyze','-','--json'],log.replaceAll('\n','\r\n')).stdout);
    const md=cli(['analyze','-','--markdown'],log);
    assert.equal(md.status,0);
    assert.equal(readFileSync(summary,'utf8'),md.stdout);
    const bad=cli(['analyze',join(dir,'private-sentinel')]);
    assert.equal(bad.status,2);
    assert.doesNotMatch(result.stdout+md.stdout+bad.stderr,/private-sentinel|internal\.js|::warning|<script>|javascript:|forged|\x60\x60\x60/);
    assert.equal(cli(['--help']).status,0);
    assert.equal(cli(['--version']).stdout.trim(),'0.1.0');
    assert.equal(cli(['analyze','-','--fail-on-findings'],'').status,0);
    assert.equal(cli(['analyze','-','--json','--markdown'],'').status,2);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
test('workspace containment and inert log names',()=>{
  const dir=mkdtempSync(join(tmpdir(),'devrescue-action-'));
  try {
    const file=join(dir,'$(echo inert); name.log');
    writeFileSync(file,'ENOSPC');
    const env={DEVRESCUE_ACTION_PATH:process.cwd(),GITHUB_WORKSPACE:dir};
    assert.equal(cli(['analyze',file],undefined,env).status,0);
    for(const bad of ['..\\outside','../outside','C:relative','\\\\host\\share',resolve('package.json')])
      assert.equal(cli(['analyze',bad],undefined,env).status,2);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
test('local analysis does not call network APIs',async t=>{
  const deny=()=>assert.fail('Unexpected network call');
  t.mock.method(globalThis,'fetch',deny);
  t.mock.method((await import('node:net')).Socket.prototype,'connect',deny);
  assert.deepEqual(compare(analyze('ENOSPC'),analyze('ENOSPC')).added,[]);
});
test('Docker build / BuildKit failures isolate stage and exit code diagnostics without leaking commands',()=>{
  const fixture=readFileSync(resolve('test/fixtures/docker-build.log'),'utf8');
  const fixtureReport=analyze(fixture);
  const buildFinding=fixtureReport.findings.find(f=>f.id==='docker-build');
  assert.ok(buildFinding);
  assert.equal(buildFinding.category,'containers');
  assert.match(buildFinding.title,/exit 127/i);
  assert.match(buildFinding.cause,/missing|PATH/i);
  assert.ok(buildFinding.steps.some(s=>s.includes('docker build --progress=plain')));

  const exit1=analyze('ERROR [builder 3/5] RUN make build\nexecutor failed running [/bin/sh -c make build]: exit code: 1');
  const f1=exit1.findings.find(f=>f.id==='docker-build');
  assert.ok(f1);
  assert.equal(f1.occurrences,2);
  assert.match(f1.title,/exited with code 1/i);

  const exit137=analyze('ERROR [builder 4/5] RUN npm run build\nAPI_TOKEN=secret-sentinel\nprocess "/bin/sh -c npm run build" did not complete successfully: exit code: 137');
  const f137=exit137.findings.find(f=>f.id==='docker-build');
  assert.ok(f137);
  assert.match(f137.title,/exit 137/i);
  assert.ok(exit137.findings.some(f=>f.id==='memory'));
  assert.ok(!JSON.stringify(exit137).includes('secret-sentinel'));
  assert.ok(!markdown(exit137).includes('secret-sentinel'));
});

test('SARIF groups results, links unique rules and keeps redacted evidence', () => {
  const line = 'src/api.ts(45,7): error TS2322: private-sentinel';
  const log = [line, line, 'src/api.ts:46:2 error TS2322: other', 'ENOSPC'].join('\n');
  const result = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(result.status, 1);
  assert.equal(result.stderr, '');
  assert.doesNotMatch(result.stdout, /private-sentinel/);
  const report = JSON.parse(result.stdout);
  assert.equal(report.version, '2.1.0');
  assert.equal(report.runs.length, 1);
  const [{tool, results}] = report.runs;
  assert.equal(tool.driver.name, 'DevRescue');
  assert.deepEqual(tool.driver.rules.map(rule => rule.id), ['typescript', 'disk']);
  assert.deepEqual(results.map(r => r.ruleId), ['typescript', 'disk']);
  for (const r of results) {
    assert.equal(tool.driver.rules[r.ruleIndex].id, r.ruleId);
    assert.equal(r.level, 'error');
    assert.match(r.message.text, /log line/);
  }
  assert.equal(results[0].properties.occurrences, 3);
  assert.equal(results[0].properties.logLine, 1);
  assert.deepEqual(results[0].locations, [{physicalLocation: {
    artifactLocation: {uri:'src/api.ts'}, region: {startLine:45, startColumn:7},
  }}]);
  assert.equal(results[1].locations, undefined);
  assert.equal(cli(['analyze','-','--format=sarif'], log).stdout, result.stdout);
});

test('SARIF normalizes relative paths and never invents locations for unsafe input', () => {
  const files = ['src\\api.ts', '../outside.ts', '/home/private.ts', 'src/[private].ts', 'src/zero.ts'];
  const log = files.map((file, i) => file + ':' + (i === 4 ? 0 : 5) + ':1 error TS2322: x').join('\n') +
    '\n  File "lib/my file.py", line 9\nModuleNotFoundError: No module named x';
  const result = cli(['analyze','-','--format','sarif'], log);
  assert.equal(result.status, 0);
  assert.doesNotMatch(result.stdout, /private|outside|zero|path omitted/);
  const {results} = JSON.parse(result.stdout).runs[0];
  assert.equal(results.length, 6);
  assert.equal(results[0].locations[0].physicalLocation.artifactLocation.uri, 'src/api.ts');
  assert.ok(results.slice(1,5).every(r => !r.locations));
  const python = results[5].locations[0].physicalLocation;
  assert.equal(python.artifactLocation.uri, 'lib/my%20file.py');
  assert.deepEqual(python.region, {startLine:9});
});

test('SARIF supports empty input, preserves summaries and rejects conflicting formats', t => {
  const empty = cli(['analyze','--format','sarif','--fail-on-findings'], '');
  assert.equal(empty.status, 0);
  assert.deepEqual(JSON.parse(empty.stdout).runs[0].results, []);
  const dir = mkdtempSync(join(tmpdir(), 'devrescue-sarif-'));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const summary = join(dir, 'summary.md');
  writeFileSync(summary, '');
  const run = cli(['analyze','examples/build.log','--format','sarif'], undefined, {GITHUB_STEP_SUMMARY:summary});
  assert.equal(run.status, 0);
  assert.ok(JSON.parse(run.stdout).runs[0].results.length);
  assert.match(readFileSync(summary,'utf8'), /^# DevRescue report/);
  for (const flags of [
    ['--format'], ['--format','other'], ['--format=sarif','--format','sarif'],
    ['--format','sarif','--markdown'], ['--json','--format=sarif'], ['--format=sarif','--bad'],
  ]) {
    const invalid = cli(['analyze','-',...flags], 'ENOSPC');
    assert.equal(invalid.status, 2);
    assert.equal(invalid.stdout, '');
  }
});

test('an unfinished terminal title preserves later diagnostics and their log lines', () => {
  const report = analyze('\x1b]0;building\nEADDRINUSE\nworker ready\x07\nENOSPC');
  assert.equal(report.totalLines, 4);
  assert.deepEqual(
    report.findings.map(({id, logLine}) => [id, logLine]),
    [['port', 2], ['disk', 4]],
  );
  for (const terminator of ['\x07', '\x1b\\']) {
    assert.equal(sanitize('left\x1b]0;title' + terminator + 'right'), 'leftright');
  }
});

test('install diagnostics suggest read-only checks for each package manager', () => {
  const fixture = name => readFileSync(resolve('test/fixtures', name), 'utf8');
  const {findings} = analyze(fixture('install-errors.txt'));
  assert.deepEqual(findings.map(f => f.id), ['npm-peer', 'pnpm-lock', 'yarn-lock']);
  assert.equal(findings[0].occurrences, 2);
  for (const [index, manager] of ['npm', 'pnpm', 'yarn'].entries()) {
    const finding = findings[index];
    assert.equal(finding.category, 'dependencies');
    assert.ok(finding.steps.includes(manager + ' --version'));
    assert.ok(finding.steps.every(step => step.endsWith(' --version') || step.startsWith('git diff -- ') || step === 'npm ls --all'));
    assert.equal(finding.automaticFix, false);
  }
  assert.deepEqual(analyze(fixture('install-notes.txt')).findings, []);
});

test('Go diagnostics link the failing lines, not the package or parent test summaries', () => {
  const log = readFileSync(resolve('test/fixtures/go-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.logLine, f.location]), [
    ['go-build', 2, {file:'./broken.go', line:4, column:9}],
    ['go-test', 5, {file:'tally_test.go', line:6}],
    ['go-test', 8, {file:'tally_test.go', line:11}],
    ['go-panic', 13, {file:'example.invalid/demo/panic/main.go', line:8}],
  ]);
  for (const f of report.findings) {
    assert.equal(f.automaticFix, false);
    assert.ok(f.steps.length);
  }
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  const results = JSON.parse(output.stdout).runs[0].results;
  assert.deepEqual(results.map(r => r.locations[0].physicalLocation.region), [
    {startLine:4, startColumn:9}, {startLine:6}, {startLine:11}, {startLine:8},
  ]);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report), /missingValue|TestEmpty|missing value|got 3/);
});

test('Go panic selects the application frame of the running goroutine', () => {
  const log = [
    'panic: example [recovered, repanicked]',
    '',
    'goroutine 18 [running]:',
    'testing.tRunner.func1()',
    '\ttesting/testing.go:2128 +0x329',
    'panic(...)',
    '\truntime/panic.go:859 +0x125',
    'example.invalid/demo.TestSample(...)',
    '\texample.invalid/demo/tally_test.go:6 +0x25',
    '',
    'goroutine 1 [chan receive]:',
    'main.other()',
    '\tother.go:21 +0x30',
  ].join('\r\n');
  const report = analyze(log);
  assert.deepEqual(report.findings[0].location, {file:'example.invalid/demo/tally_test.go', line:6});
  assert.equal(report.findings[0].logLine, 1);
  const [short] = analyze('panic: runtime error: unexpected value\n\ngoroutine 1 [running]:\n\ngoroutine 2 [waiting]:\nmain.other()\n\tother.go:8').findings;
  assert.equal(short.location, null);
});

test('Go verbose and repeated diagnostics keep their source without absorbing other failures', () => {
  const [first, second, third] = analyze([
    '=== RUN   TestTotal',
    '    tally_test.go:6: first',
    '--- FAIL: TestTotal (0.00s)',
    '--- FAIL: TestTotal',
    '    tally_test.go:6: second',
    '--- FAIL: TestNoMessage (0.00s)',
    'FAIL src/app.test.js',
  ].join('\n')).findings;
  assert.equal(first.id, 'go-test');
  assert.deepEqual(first.location, {file:'tally_test.go', line:6});
  assert.equal(first.occurrences, 2);
  assert.equal(second.id, 'go-test');
  assert.equal(second.location, null);
  assert.equal(third.id, 'test-failure');
});

test('Passing Go tests, ordinary messages and other stack formats are not Go failures', () => {
  const log = readFileSync(resolve('test/fixtures/go-non-failures.txt'), 'utf8');
  // The Rust panic line is another stack format: a Rust finding, not a Go one.
  assert.deepEqual(analyze(log).findings.map(f => f.id), ['rust-panic']);
  const nextPackage = analyze(log + '--- FAIL: TestOK (0.00s)');
  assert.equal(nextPackage.findings.find(f => f.id === 'go-test').location, null);
});

test('Node.js crashes are reported once, at the first application line', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/node-crashes.txt'), 'utf8'));
  const app = '/home/runner/work/app/src/';
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.logLine, f.occurrences]), [
    ['node-exception', 'Uncaught TypeError', {file:app+'type.js', line:2, column:20}, 6, 1],
    // The error comes from a dependency, and the application called it.
    ['node-exception', 'Uncaught TypeError', {file:app+'library.js', line:3, column:5}, 24, 1],
    // The stack of a syntax error does not contain the broken file.
    ['node-exception', 'JavaScript syntax error', {file:app+'syntax.mjs', line:2, column:14}, 42, 1],
    ['js-module', 'Module cannot be resolved', {file:app+'missing.js', line:2, column:1}, 61, 1],
    ['js-module', 'Module cannot be resolved', null, 87, 1],
    ['node-require-esm', 'ES module loaded with require()', {file:app+'esm.js', line:1, column:15}, 109, 1],
    ['node-unhandled-rejection', 'Promise rejected without a handler', null, 122, 1],
    ['node-unhandled-rejection', 'Promise rejected without a handler', {file:app+'job list.mjs', line:9, column:12}, 136, 1],
    ['node-unhandled-rejection', 'Promise rejected without a handler', {file:app+'legacy.js', line:2, column:9}, 143, 1],
    // A more specific rule explains this one.
    ['port', 'Port is already occupied', null, 154, 1],
  ]);
  assert.ok(report.findings[2].steps.includes('node --check <file>'));
  assert.ok(report.findings.filter(f => f.id.startsWith('node-')).every(f => f.category === 'runtime'));
});

test('handled errors, documentation and other caret output are not Node.js crashes', () => {
  assert.deepEqual(analyze(readFileSync(resolve('test/fixtures/node-non-crashes.txt'), 'utf8')).findings, []);
});

test('Node.js crash names and messages stay out of the report, and Windows paths are found', () => {
  const crash = (file, name) => `${file}:3\nthrow error;\n^\n\n${name}: customer 4711 is unknown\nsecond line\n    at find (${file}:3:7)\n    at node:internal/main/run_main_module:33:47\n`;
  const [finding] = analyze(crash('/app/src/find.js', 'AcmeCustomerError')).findings;
  assert.equal(finding.title, 'Node.js stopped on an uncaught error');
  assert.deepEqual(finding.location, {file:'/app/src/find.js', line:3, column:7});
  assert.doesNotMatch(JSON.stringify(finding), /Acme|4711/);
  const windows = analyze(crash('C:\\app (1)\\src\\find.js', 'TypeError'));
  assert.equal(windows.findings[0].location.line, 3);
  // Two different errors at one place are two findings.
  assert.equal(analyze(crash('/app/a.js', 'TypeError') + '\n' + crash('/app/a.js', 'RangeError')).findings.length, 2);
  assert.equal(analyze(crash('/app/a.js', 'TypeError') + '\n' + crash('/app/a.js', 'TypeError')).findings[0].occurrences, 2);
});

test('an error code that Node.js prints again below its message is counted once', () => {
  const error = "Error: connect ECONNREFUSED 127.0.0.1:5432\n    at TCPConnectWrap.afterConnect (node:net:1611:16) {\n  errno: -111,\n  code: 'ECONNREFUSED'\n}\n";
  const once = analyze(error).findings;
  assert.deepEqual(once.map(f => f.occurrences), once.map(() => 1));
  assert.deepEqual(analyze(error + '\n' + error).findings.map(f => f.occurrences), once.map(() => 2));
  // Without the message, the property is all there is.
  assert.deepEqual(analyze("{\n  code: 'ERR_REQUIRE_ESM'\n}").findings.map(f => f.id), ['node-require-esm']);
});

test('Verbose subtests associate assertions with their own name across interleaved output', () => {
  const log = [
    '=== RUN   TestList/left',
    '=== PAUSE TestList/left',
    '=== RUN   TestList/right',
    '=== CONT  TestList/left',
    '    list_test.go:6: starting',
    '    list_test.go:7: first',
    '=== CONT  TestList/right',
    '    list_test.go:10: starting',
    '    list_test.go:11: second',
    '--- FAIL: TestList (0.00s)',
    '    --- FAIL: TestList/left (0.00s)',
    '    --- FAIL: TestList/right (0.00s)',
  ].join('\n');
  assert.deepEqual(analyze(log).findings.map(f => f.location.line), [7, 11]);
});

test('Go data races link the application line of the access, and the raced test has no source of its own', () => {
  const log = readFileSync(resolve('test/fixtures/go-race.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.logLine, f.location, f.occurrences]), [
    ['go-race', 2, {file:'/home/runner/work/demo/demo/tally/counter.go', line:14}, 2],
    ['go-race', 22, {file:'/home/runner/work/demo/demo/report/log.go', line:31}, 1],
    ['go-test', 44, null, 1],
    ['go-test', 46, {file:'log_test.go', line:22}, 1],
  ]);
  assert.equal(report.findings[0].category, 'runtime');
  assert.ok(report.findings[0].steps.includes('go test -race -run <TestName> -count=10 <package>'));
  const output = cli(['analyze','-','--fail-on-findings','--json'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + markdown(report), /0x00c0|Counter|TestAdd|empty report/);
});

test('Text about data races, other race detectors and an access without a header report nothing', () => {
  const log = readFileSync(resolve('test/fixtures/go-race-notes.txt'), 'utf8');
  assert.deepEqual(analyze(log).findings, []);
});

test('Go race frames skip the standard library, also on Windows and with -trimpath', () => {
  const locate = (...frames) => analyze(['WARNING: DATA RACE', 'Write at 0x00c0000140a8 by main goroutine:',
    ...frames.flatMap(([call, at]) => ['  ' + call, '      ' + at + ' +0x44']), '', 'Goroutine 7 (finished) created at:',
    '  main.start()', '      /app/start.go:3 +0x8'].join('\r\n')).findings[0].location;
  for (const library of [
    ['runtime.mapassign_faststr()', '/usr/local/go/src/runtime/map_faststr.go:203'],
    ['sync/atomic.AddInt64()', 'C:/Program Files/Go/src/sync/atomic/asm.s.go:9'],
    ['encoding/json.(*Decoder).Decode()', 'encoding/json/stream.go:63'],
  ]) assert.deepEqual(locate(library, ['main.main.func1()', '/work/demo/main.go:12']), {file:'/work/demo/main.go', line:12});
  assert.deepEqual(locate(['example.invalid/runtime.Load()', '/go/src/example.invalid/runtime/load.go:5']),
    {file:'/go/src/example.invalid/runtime/load.go', line:5});
  assert.deepEqual(locate(['tally.Add()', '/home/dev/tally/add.go:8']), {file:'/home/dev/tally/add.go', line:8});
  // Without any application frame, the library line is still better than none.
  assert.deepEqual(locate(['runtime.racewrite()', '/usr/local/go/src/runtime/race.go:7']), {file:'/usr/local/go/src/runtime/race.go', line:7});
});

test('a race outside of a test replaces the generic package failure, and verbose tests keep their own line', () => {
  const race = ['==================', 'WARNING: DATA RACE', 'Write at 0x00c0000140a8 by goroutine 8:', '  main.add()', '      /app/add.go:4 +0x44', '=================='];
  assert.deepEqual(analyze([...race, 'testing: race detected outside of test execution', 'FAIL', 'FAIL\texample.invalid/demo\t0.021s', 'FAIL'].join('\n'))
    .findings.map(f => f.id), ['go-race']);
  const [, failed] = analyze([...race, '=== RUN   TestAdd', '    add_test.go:9: got 1, want 2', '    testing.go:1490: race detected during execution of test',
    '--- FAIL: TestAdd (0.00s)'].join('\n')).findings;
  assert.deepEqual(failed.location, {file:'add_test.go', line:9});
});

test('Go build paths with spaces need a directory or package header', () => {
  for (const file of ['./bad source.go', 'app/a/bad source.go', 'bad source.go']) {
    const header = file === 'bad source.go' ? '# example.invalid/demo\n' : '';
    const [finding] = analyze(header + file + ':2:20: undefined: typo').findings;
    assert.deepEqual(finding.location, {file, line:2, column:20});
  }
});

test('Go test chooses the last reported line in normal and verbose output', () => {
  const details = '    table example_test.go:5: proceed\n    table example_test.go:6: oops';
  const fail = '--- FAIL: TestCheck (0.00s)';
  const ordinary = analyze(fail + '\n' + details);
  const verbose = analyze('=== RUN   TestCheck\n' + details + '\n' + fail);
  assert.deepEqual(ordinary.findings[0].location, {file:'table example_test.go', line:6});
  assert.equal(compare(ordinary, verbose).recurring.length, 1);
});

test('Go stack paths follow the existing path and export rules', () => {
  const log = 'panic: example\n[signal SIGSEGV]\n\ngoroutine 1 [running]:\nmain.main()\n\tC:/demo folder/main.go:19 +0x55';
  const report = analyze(log);
  assert.deepEqual(report.findings[0].location, {file:'[path omitted]', line:19});
  assert.doesNotMatch(JSON.stringify(report) + markdown(report), /demo folder/);
});

test('A second panic in a deferred call shares the same Go stack', () => {
  const log = [
    'panic: operation failed',
    '\tpanic: cleanup failed',
    '',
    'goroutine 1 [running]:',
    'main.main.func1()',
    '\tmain.go:4 +0x25',
    'panic(...)',
    '\truntime/panic.go:859 +0x125',
    'main.main()',
    '\tmain.go:5 +0x3e',
  ].join('\n');
  const {findings} = analyze(log);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, 'go-panic');
  assert.deepEqual(findings[0].location, {file:'main.go', line:4});
});

test('a build error only suppresses a build summary for the same Go package', () => {
  const {findings} = analyze([
    '# example.invalid/first',
    './main.go:4:8: undefined: value',
    'FAIL\texample.invalid/other [build failed]',
    'FAIL\texample.invalid/first [build failed]',
    'FAIL\texample.invalid/third [setup failed]',
  ].join('\n'));
  assert.deepEqual(findings.map(f => [f.id, f.logLine, f.occurrences]), [
    ['go-build', 2, 1],
    ['test-failure', 3, 2],
  ]);
});

test('Go coverage, benchmark and panic trailers do not repeat a located failure', () => {
  const summary = 'FAIL\texample.invalid/demo\t0.003s';
  for (const trailer of ['coverage: [no statements]', 'coverage: 50.0% of statements in ./...', 'exit status 1', 'coverage: [no statements]\nexit status 1']) {
    const {findings} = analyze(['--- FAIL: TestTotal', '    sum_test.go:3: mismatch', 'FAIL', trailer, summary].join('\n'));
    assert.deepEqual(findings.map(f => f.id), ['go-test']);
  }
  const panic = ['panic: missing value', '', 'goroutine 1 [running]:', 'example.invalid/demo.init.0()', '\tmain.go:2 +0x25'];
  assert.deepEqual(analyze([...panic, summary].join('\n')).findings.map(f => f.id), ['go-panic']);
  // A TestMain that exits without running tests has no more specific finding.
  assert.deepEqual(analyze(['exit status 1', summary].join('\n')).findings.map(f => f.id), ['test-failure']);
});

test('Go external tests distinguish the tested package from a real _test suffix', () => {
  const {findings} = analyze([
    '# demo/one_test [demo/one.test]',
    'one/suite_test.go:3:42: undefined: x',
    '# demo/two_test [demo/two_test.test]',
    'two_test/suite_test.go:3:42: undefined: y',
    'FAIL\tdemo/one [build failed]',
    'FAIL\tdemo/two_test [build failed]',
    'FAIL\tdemo/two [build failed]',
  ].join('\n'));
  assert.deepEqual(findings.map(f => [f.id, f.logLine]), [
    ['go-build', 2], ['go-build', 4], ['test-failure', 7],
  ]);
});

test('Go vet summaries keep unrelated build and nested test failures', () => {
  const log = readFileSync(resolve('test/fixtures/go-vet.txt'), 'utf8');
  // The external tests report exposed_test. The separate consumer_test
  // package really has that suffix and must not hide consumer's build failure.
  assert.deepEqual(analyze(log).findings.map(f => [f.id, f.logLine, f.occurrences]), [
    ['go-build', 2, 1],
    ['go-build', 5, 1],
    ['go-build', 8, 1],
    ['go-build', 11, 1],
    ['test-failure', 13, 1],
    ['go-test', 19, 1],
  ]);
  const passed = readFileSync(resolve('test/fixtures/go-vet-passed.txt'), 'utf8');
  assert.deepEqual(analyze(passed).findings, []);
});

test('Local Go vet diagnostics use the package summary to resolve external tests', () => {
  const log = readFileSync(resolve('test/fixtures/go-vet-local.txt'), 'utf8');
  const run = cli(['analyze', '--stdin', '--format', 'sarif', '--fail-on-findings'], log);
  assert.equal(run.status, 1);
  const results = JSON.parse(run.stdout).runs[0].results;
  assert.deepEqual(results.map(r => r.ruleId), ['go-build', 'go-build']);
  assert.deepEqual(results.map(r => r.locations[0].physicalLocation.artifactLocation.uri),
    ['another_test.go', 'value_test.go']);
});

test('Go vet can report a versioned workspace module under a different directory', () => {
  const log = readFileSync(resolve('test/fixtures/go-vet-workspace.txt'), 'utf8');
  const {findings} = analyze(log);
  assert.deepEqual(findings.map(f => [f.id, f.location]), [
    ['go-build', {file:'component/simple_test.go', line:3, column:43}],
  ]);
});

test('pytest failures link the last traceback frame of each test, one finding per failure line', () => {
  const log = readFileSync(resolve('test/fixtures/pytest-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.logLine, f.location, f.occurrences]), [
    ['pytest-failure', 54, {file:'tests/test_math.py', line:7}, 1],
    ['pytest-failure', 55, {file:'src/demo/calc.py', line:9}, 1],
    ['pytest-failure', 56, {file:'tests/test_shapes.py', line:21}, 2],
  ]);
  for (const f of report.findings) {
    assert.equal(f.category, 'tests');
    assert.equal(f.automaticFix, false);
    assert.ok(f.steps.length);
  }
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  const results = JSON.parse(output.stdout).runs[0].results;
  assert.deepEqual(results.map(r => r.locations[0].physicalLocation.region), [{startLine:7}, {startLine:9}, {startLine:21}]);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report), /test_add|test_divide|test_square|side0|area mismatch|assert 4 == 5|division by zero/);
});

test('pytest --tb=short frames and a summary without a FAILURES section', () => {
  const short = [
    '=================================== FAILURES ===================================',
    '___________________________________ test_add ___________________________________',
    'tests/test_math.py:7: in test_add',
    '    assert add(2, 2) == 5',
    'E   assert 4 == 5',
    '=========================== short test summary info ============================',
    'FAILED tests/test_math.py::test_add - assert 4 == 5',
  ].join('\n');
  assert.deepEqual(analyze(short).findings.map(f => [f.id, f.location]), [['pytest-failure', {file:'tests/test_math.py', line:7}]]);
  const summaryOnly = analyze('FAILED tests/test_math.py::test_add - assert 4 == 5\n1 failed in 0.01s');
  assert.deepEqual(summaryOnly.findings.map(f => [f.id, f.location]), [['pytest-failure', null]]);
});

test('passing, xfailed and xpassed pytest runs report nothing', () => {
  const log = readFileSync(resolve('test/fixtures/pytest-non-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.equal(report.recognized, false);
  assert.deepEqual(report.findings, []);
  assert.deepEqual(analyze('E   AssertionError: not in a summary\ntests/test_math.py:7: AssertionError').findings, []);
});


test('Python tracebacks, single and chained, are located at the deepest project frame', () => {
  const log = readFileSync(resolve('test/fixtures/python-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['python-key', 'Python key lookup failed', {file:'shop/settings.py', line:30}, 1],
    ['python-key', 'Python key lookup failed', {file:'shop/export.py', line:8}, 2],
    ['python-import', 'Python import is incompatible', {file:'shop/export.py', line:10}, 1],
    ['python-import', 'Python import failed', {file:'shop/report.py', line:17}, 1],
    ['python-syntax', 'Python syntax error', {file:'shop/broken.py', line:4}, 1],
    ['python-module', 'Python module is unavailable', {file:'shop/plugins.py', line:9}, 1],
    ['test-failure', 'Test assertion failed', {file:'tests/test_cart.py', line:14}, 1],
    ['test-failure', 'Test assertion failed', {file:'tests/test_cart.py', line:19}, 1],
  ]);
  for (const f of report.findings) {
    assert.match(log.split('\n')[f.logLine-1], /^\w+Error: /);
    assert.equal(f.automaticFix, false);
    assert.ok(f.steps.length);
  }
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /SHOP_ZONE|parquet|xlsx|fallback_writer|no usable writer|never closed|shop_extras|test_sum|20 != 30/);
});

test('Python frames in installed packages and the standard library are used only without a project frame', () => {
  const trace = (...files) => analyze(['Traceback (most recent call last):',
    ...files.map((file, i) => `  File "${file}", line ${i+1}, in f`), "KeyError: 'x'"].join('\n')).findings[0].location;
  for (const library of [
    '/usr/lib/python3.12/json/decoder.py', '/usr/lib/python3/dist-packages/yaml/__init__.py', '/opt/py/lib/python3.13t/enum.py',
    '.venv/lib/python3.12/site-packages/click/core.py', '.venv\\Lib\\site-packages\\click\\core.py',
    'C:\\hostedtoolcache\\windows\\Python\\3.12.7\\x64\\Lib\\json\\decoder.py', 'C:\\Python312\\Lib\\enum.py', '<frozen runpy>',
  ]) {
    assert.deepEqual(trace('app/main.py', library), {file:'app/main.py', line:1}, library);
    assert.equal(trace(library, 'app/main.py', library).line, 2, library);
    assert.equal(trace(library, library).line, 2, library);
  }
  for (const project of ['lib/python_tools/run.py', 'src/Lib/run.py', 'python/Lib/run.py', 'site-packages.py'])
    assert.deepEqual(trace('app/main.py', project), {file:project, line:2}, project);
});

test('a new traceback does not reuse a frame of the one before it', () => {
  const log = [
    'Traceback (most recent call last):', '  File "app/first.py", line 3, in <module>', "KeyError: 'x'",
    'ERROR Traceback (most recent call last):', '  File "/usr/lib/python3.12/runpy.py", line 88, in _run_code', "KeyError: 'y'",
  ].join('\n');
  assert.deepEqual(analyze(log).findings.map(f => f.location), [
    {file:'app/first.py', line:3}, {file:'/usr/lib/python3.12/runpy.py', line:88},
  ]);
});

test('a syntax error during pytest collection is located in the file that failed to parse', () => {
  const log = [
    '==================================== ERRORS ====================================',
    '____________________ ERROR collecting tests/test_cart.py _____________________',
    'tests/test_cart.py:1: in <module>',
    '    import shop.broken',
    'E     File "shop/broken.py", line 4',
    'E       def run(',
    'E              ^',
    "E   SyntaxError: '(' was never closed",
    '=========================== short test summary info ============================',
    'ERROR tests/test_cart.py',
  ].join('\n');
  assert.deepEqual(analyze(log).findings.map(f => [f.id, f.location]), [['python-syntax', {file:'shop/broken.py', line:4}]]);
});

test('IndentationError and pip PEP 668 errors are located and can appear in one log', () => {
  const indentation = analyze('Traceback (most recent call last):\n  File "app/main.py", line 4, in <module>\n    def run():\nIndentationError: expected an indented block');
  assert.deepEqual(indentation.findings.map(f => [f.id, f.category, f.location]), [
    ['python-indentation', 'build', {file:'app/main.py', line:4}],
  ]);
  const pytestStyle = analyze('tests/test_app.py:1: in <module>\nE     File "app/main.py", line 2\nE       x = 1\nE   IndentationError: unexpected indent');
  assert.deepEqual(pytestStyle.findings.map(f => [f.id, f.location]), [
    ['python-indentation', {file:'app/main.py', line:2}],
  ]);
  const both = analyze([
    'Traceback (most recent call last):',
    '  File "shop/worker.py", line 7, in run',
    'IndentationError: unexpected indent',
    'error: externally-managed-environment',
    '',
    '× This environment is externally managed',
  ].join('\n'));
  assert.deepEqual(both.findings.map(f => [f.id, f.category, f.location]), [
    ['python-indentation', 'build', {file:'shop/worker.py', line:7}],
    ['pip-externally-managed', 'dependencies', null],
  ]);
  const pip = both.findings[1];
  assert.ok(pip.steps.some(s => /virtual environment|venv/i.test(s)));
  assert.ok(pip.steps.some(s => /pipx/i.test(s)));
  assert.ok(!JSON.stringify(pip).includes('break-system-packages'));
});

test('IndentationError without a frame and sentences mentioning both names report nothing', () => {
  for (const log of [
    'IndentationError: unexpected indent',
    'E   IndentationError: unexpected indent',
    'The IndentationError exception is raised when a block is misindented.',
    'Pip reports error: externally-managed-environment when PEP 668 applies.',
    'error: externally-managed-environment is described in PEP 668.',
    'externally-managed-environment is not a command.',
  ]) assert.deepEqual(analyze(log).findings, [], log);
});

test('Python exception names without a traceback report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/python-non-failures.txt'), 'utf8'));
  assert.equal(report.recognized, false);
  assert.deepEqual(report.findings, []);
});

test('unittest keeps its failure count when no traceback was recognized', () => {
  const log = 'Traceback (most recent call last):\n  File "tests/test_cart.py", line 9, in test_total\nValueError: x\n\nFAILED (errors=1)';
  assert.deepEqual(analyze(log).findings.map(f => [f.id, f.location]), [['test-failure', null]]);
});

test('pytest matches repeated test names by module, regardless of summary order', () => {
  const log = [
    '================================ FAILURES ================================',
    '________________________________ test_load ________________________________',
    'tests/test_first.py:3: in test_load',
    'src/parser.py:17: ValueError',
    '________________________________ test_load ________________________________',
    'tests/test_second.py:8: AssertionError',
    '======================== short test summary info =========================',
    'FAILED tests/test_second.py::test_load - assert 0',
    'FAILED tests/test_first.py::test_load - ValueError',
  ].join('\n');
  assert.deepEqual(analyze(log).findings.map(f => [f.location, f.occurrences]), [
    [{file: 'tests/test_second.py', line: 8}, 1],
    [{file: 'src/parser.py', line: 17}, 1],
  ]);
});

test('Terraform errors group by .tf file and line without leaking block details', () => {
  const log = readFileSync(resolve('test/fixtures/terraform-errors.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.location, f.occurrences]), [
    ['terraform', {file: 'main.tf', line: 12}, 2],
    ['terraform', {file: 'modules/network/main.tf', line: 27}, 1],
    ['terraform', null, 1],
    ['terraform', {file: 'variables.tf', line: 5}, 1],
  ]);
  for (const f of report.findings) {
    assert.equal(f.category, 'infrastructure');
    assert.equal(f.automaticFix, false);
    assert.ok(f.steps.length);
  }
  const output = cli(['analyze', '-', '--format', 'sarif', '--fail-on-findings'], log);
  assert.equal(output.status, 1);
  const results = JSON.parse(output.stdout).runs[0].results;
  assert.deepEqual(results.map(r => r.locations?.[0]?.physicalLocation), [
    {artifactLocation: {uri: 'main.tf'}, region: {startLine: 12}},
    {artifactLocation: {uri: 'modules/network/main.tf'}, region: {startLine: 27}},
    undefined,
    {artifactLocation: {uri: 'variables.tf'}, region: {startLine: 5}},
  ]);
  assert.doesNotMatch(
    output.stdout + JSON.stringify(report) + markdown(report),
    /private_logs|internal_subnet|deploy_region|synthetic-lock-id|Missing required argument|Invalid CIDR block|acquiring the state lock/,
  );
});

test('Terraform warnings, valid plans and unrelated Error lines report nothing', () => {
  const log = readFileSync(resolve('test/fixtures/terraform-non-errors.txt'), 'utf8');
  const report = analyze(log);
  assert.equal(report.recognized, false);
  assert.deepEqual(report.findings, []);
});

test('rustc errors, Clippy lints and panics are located at the reported file and line', () => {
  const log = readFileSync(resolve('test/fixtures/rust-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['rust-compiler', 'Rust compiler error E0308', {file:'src/main.rs', line:4, column:18}, 1],
    ['rust-compiler', 'Rust compiler error E0425', {file:'src/lib.rs', line:12, column:5}, 2],
    ['rust-compiler', 'Clippy lint bool_comparison denied', {file:'src/flags.rs', line:3, column:8}, 1],
    ['rust-panic', 'Rust panic', {file:'src/parse.rs', line:27, column:9}, 1],
    ['rust-panic', 'Rust panic', {file:'src/parse.rs', line:41, column:30}, 1],
    ['rust-panic', 'Rust panic', {file:'src/bin/report.rs', line:18, column:13}, 1],
  ]);
  assert.equal(report.findings[0].steps[0], 'rustc --explain E0308');
  assert.equal(report.findings[2].steps[0], 'cargo clippy --explain bool_comparison');
  assert.deepEqual(report.findings.map(f => f.category), ['build', 'build', 'build', 'runtime', 'runtime', 'runtime']);
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  const results = JSON.parse(output.stdout).runs[0].results;
  assert.deepEqual(results.map(r => r.locations[0].physicalLocation.region), [
    {startLine:4, startColumn:18}, {startLine:12, startColumn:5}, {startLine:3, startColumn:8},
    {startLine:27, startColumn:9}, {startLine:41, startColumn:30}, {startLine:18, startColumn:13},
  ]);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /totl|three|enabled|parses_input|rejects_empty|left == right|unwrap|index out of bounds|could not compile/);
});

test('rustc --error-format=short is read; a header without a Rust location is not', () => {
  assert.deepEqual(analyze('src/main.rs:4:18: error[E0308]: mismatched types\nsrc/lib.rs:2:1: error: expected item').findings
    .map(f => [f.title, f.location]), [
    ['Rust compiler error E0308', {file:'src/main.rs', line:4, column:18}],
    ['Rust compilation failed', {file:'src/lib.rs', line:2, column:1}],
  ]);
  for (const log of [
    'error: could not compile `demo` (lib) due to 2 previous errors',
    'error[E0308]: mismatched types\n\n --> src/main.rs:4:18',
    'error: invalid type: integer `1`, expected a string\n --> Cargo.toml:3:11',
    "  thread 'main' panicked at src/main.rs:2:5:",
  ]) assert.deepEqual(analyze(log).findings.filter(f => f.id.startsWith('rust-')), [], log);
});

test('panics of Rust 1.91 and later, which print the thread ID, are located', () => {
  const log = ["thread 'main' (16088) panicked at src/main.rs:3:21:", 'index out of bounds: the len is 0 but the index is 3',
    "thread '<unnamed>' (8880) panicked at src/main.rs:9:44:", 'boom'].join('\n');
  assert.deepEqual(analyze(log).findings.map(f => [f.id, f.location, f.logLine]), [
    ['rust-panic', {file:'src/main.rs', line:3, column:21}, 1],
    ['rust-panic', {file:'src/main.rs', line:9, column:44}, 3],
  ]);
  assert.equal(cli(['analyze','-','--fail-on-findings'], log).status, 1);
  for (const line of ["thread 'main' (id) panicked at src/main.rs:3:21:", "+ grep \"thread 'main' (16088) panicked at src/main.rs:3:21:\" expected.txt"])
    assert.deepEqual(analyze(line).findings, [], line);
});

test('cargo and linker failures without a Rust location are reported once', () => {
  const log = readFileSync(resolve('test/fixtures/cargo-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.location, f.occurrences]), [
    ['rust-panic', {file:'src/lib.rs', line:5, column:17}, 1],
    ['rust-panic', {file:'src/lib.rs', line:9, column:44}, 2],
    ['cargo-build-script', {file:'build.rs', line:1, column:13}, 1],
    ['cargo-build-script', null, 1],
    ['rust-linker', null, 1],
    ['cargo-dependency', null, 2],
    ['cargo-lock', null, 1],
    ['cargo-manifest', {file:'Cargo.toml', line:5, column:14}, 1],
    ['cargo-manifest', {file:'[path omitted]', line:5, column:14}, 1],
    ['cargo-manifest', null, 1],
  ]);
  assert.deepEqual([...new Set(report.findings.map(f => f.id + ' ' + f.category))], ['rust-panic runtime', 'cargo-build-script build',
    'rust-linker build', 'cargo-dependency dependencies', 'cargo-lock dependencies', 'cargo-manifest build']);
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /okdep|no-such-crate|badlib|nofeature|nowhere_to_be_found|pkg-config|no compiler found|boom|left == right|unclosed/);
});

test('the wording of older cargo versions is read', () => {
  const manifest = 'error: failed to parse manifest at `/app/Cargo.toml`\n\nCaused by:\n  could not parse input as TOML\n\nCaused by:\n  TOML parse error at line 8, column 27\n    |\n  8 | native = {';
  assert.deepEqual(analyze(manifest).findings.map(f => [f.id, f.location]), [['cargo-manifest', {file:'/app/Cargo.toml', line:8, column:27}]]);
  assert.deepEqual(analyze('error: the lock file /app/Cargo.lock needs to be updated but --frozen was passed to prevent this').findings.map(f => f.id), ['cargo-lock']);
  const get = 'error: failed to get `a` as a dependency of package `b v0.1.0 (/app)`\n\nCaused by:\n  failed to load source for dependency `a`';
  assert.deepEqual(analyze(get).findings.map(f => f.id), ['cargo-dependency']);
  // A manifest error earlier in the log does not hide a later, separate dependency error.
  assert.deepEqual(analyze('error: unclosed table\n --> Cargo.toml:5:14\n  |\n\n' + get).findings.map(f => f.id), ['cargo-manifest', 'cargo-dependency']);
});

test('a build script error does not borrow the panic of a later command', () => {
  const log = 'error: failed to run custom build command for `a v0.1.0 (/app)`\n\nCaused by:\n  --- stderr\n  no tool\nerror: test failed\n  thread \'main\' panicked at src/main.rs:2:5:';
  assert.deepEqual(analyze(log).findings.map(f => [f.id, f.location]), [['cargo-build-script', null]]);
});

test('cargo warnings, notes and quoted cargo errors report nothing', () => {
  for (const line of [
    'warning: /app/Cargo.toml: unused manifest key: package.nam\n --> Cargo.toml:3:1',
    'warning: linking with `cc` failed: retrying',
    '  error: linking with `cc` failed: exit status: 1',
    '+ grep "error: no matching package named `a` found" cargo.log',
    'error: no matching package manager found',
    'error: could not compile `demo` (lib) due to 1 previous error',
    'error: test failed, to rerun pass `--lib`',
    'error: expected a table\n --> config/app.toml:3:11',
  ]) assert.deepEqual(analyze(line).findings, [], line);
});

test('Rust warnings, passing tests and quoted panics report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/rust-non-failures.txt'), 'utf8'));
  assert.equal(report.recognized, false);
  assert.deepEqual(report.findings, []);
});

test('C# compiler errors and .NET test failures are located once per file and line', () => {
  const log = readFileSync(resolve('test/fixtures/dotnet-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['dotnet-compiler', 'C# compiler error CS1002', {file:'/home/runner/work/shop/src/Shop/Program.cs', line:5, column:31}, 1],
    ['dotnet-compiler', 'C# compiler error CS0103', {file:'/home/runner/work/shop/src/Shop/Cart.cs', line:18, column:20}, 2],
    ['dotnet-compiler', 'C# compiler error CS0029', {file:'[path omitted]', line:42, column:9}, 1],
    ['dotnet-test', '.NET test failed', {file:'/home/runner/work/shop/tests/Shop.Tests/CartTests.cs', line:15}, 1],
    ['dotnet-test', '.NET test failed', {file:'/home/runner/work/shop/src/Shop/Pricing.cs', line:27}, 2],
    ['dotnet-test', '.NET test failed', null, 1],
  ]);
  assert.deepEqual(report.findings.map(f => f.category), ['build', 'build', 'build', 'tests', 'tests', 'tests']);
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /totl|Shop\.csproj|TargetFramework|Total_AddsItems|Parse_RejectsEmpty|Checkout_TimesOut|Values differ|FormatException|CS0168/);
});

test('MSBuild summary repeats count only for errors that were not already reported', () => {
  const error = 'src/App/Program.cs(3,1): error CS1513: } expected [src/App/App.csproj]';
  const once = analyze([error, '', 'Build FAILED.', '', error, '    0 Warning(s)', '    1 Error(s)'].join('\n'));
  assert.deepEqual(once.findings.map(f => f.occurrences), [1]);
  const summaryOnly = analyze(['Build FAILED.', error, '    1 Error(s)'].join('\n'));
  assert.deepEqual(summaryOnly.findings.map(f => [f.id, f.location]), [['dotnet-compiler', {file:'src/App/Program.cs', line:3, column:1}]]);
  const nextBuild = analyze([error, 'Build FAILED.', error, '    1 Error(s)', error].join('\n'));
  assert.deepEqual(nextBuild.findings.map(f => f.occurrences), [2]);
});

test('a .NET test without a stack trace does not borrow the next test frame', () => {
  const log = [
    '  Failed App.Tests.First [1 s]',
    '  Error Message:',
    '   Test exceeded the timeout.',
    '  Failed App.Tests.Second [2 ms]',
    '  Stack Trace:',
    '     at App.Tests.Second() in /src/App.Tests/SecondTests.cs:line 9',
  ].join('\n');
  assert.deepEqual(analyze(log).findings.map(f => f.location), [null, {file:'/src/App.Tests/SecondTests.cs', line:9}]);
});

test('.NET warnings, passing and skipped tests and lookalike lines report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/dotnet-non-failures.txt'), 'utf8'));
  assert.equal(report.recognized, false);
  assert.deepEqual(report.findings, []);
});

test('Terraform handles ANSI colors, .tfvars/.tf.json paths and omits unsafe paths', () => {
  const log = [
    '\x1b[31m│\x1b[0m \x1b[1m\x1b[31mError: Invalid value\x1b[0m',
    '\x1b[31m│\x1b[0m',
    '\x1b[31m│\x1b[0m   on envs/prod.tfvars line 4:',
    '\x1b[31m╵\x1b[0m',
    '│ Error: Unsupported block type',
    '│   on stack.tf.json line 8, in resource "aws_instance" "web":',
    '╵',
    '│ Error: Invalid reference',
    '│   on src/ação.tf line 3, in resource "null_resource" "demo":',
    '╵',
    '│ Error: Invalid reference',
    '│   on ../outside.tf line 9, in resource "null_resource" "demo":',
    '╵',
  ].join('\n');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.location]), [
    ['terraform', {file: 'envs/prod.tfvars', line: 4}],
    ['terraform', {file: 'stack.tf.json', line: 8}],
    ['terraform', {file: '[path omitted]', line: 3}],
    ['terraform', {file: '[path omitted]', line: 9}],
  ]);
  assert.doesNotMatch(JSON.stringify(report) + markdown(report), /ação|outside\.tf|\x1b/);
});

test('Rust patterns stay linear on long lines', () => {
  const start = performance.now();
  for (const line of [
    "thread 'a' panicked at '" + "', a".repeat(4000),
    "thread 'a' panicked at ''', " + 'a'.repeat(16000),
    'error: ' + 'a'.repeat(16000),
    "thread 'a' (" + '1'.repeat(16000),
    'error: linking with `' + 'a'.repeat(16000),
    'error: the lock file ' + ' needs to be updated but --'.repeat(600),
    'error: a\n --> ' + 'a/'.repeat(8000),
    'error: failed to run custom build command for `a`\n' + ('  ' + "thread 'a' panicked at ".repeat(600) + '\n').repeat(40),
    'a'.repeat(16000) + '.rs:1',
  ]) analyze(line);
  assert.ok(performance.now() - start < 2000);
});

test('.NET patterns stay linear on long lines', () => {
  const start = performance.now();
  analyze(['  Failed A.B [1 ms]', '   at ' + ' in a'.repeat(3000)].join('\n'));
  analyze(['  Failed A.B [1 ms]', '   at ' + ' in a'.repeat(3000) + '.cs:line 1'].join('\n'));
  analyze('a'.repeat(16000) + '.cs(1,1): error CS1002: x');
  analyze('a('.repeat(8000));
  analyze('  Failed x' + ' [1'.repeat(5000));
  assert.ok(performance.now() - start < 2000);
});

test('TypeScript findings name the code and lead with a hint for common codes', () => {
  const log = [
    "src/api.ts(45,7): error TS2322: Type 'string' is not assignable to type 'number'.",
    "src/api.ts(45,7): error TS2322: Type 'string' is not assignable to type 'number'.",
    "src/load.ts:3:22 - error TS2307: Cannot find module './missing' or its corresponding type declarations.",
    '',
    "3 import { load } from './missing';",
    '                       ~~~~~~~~~~~',
    "src/user.ts(9,15): error TS18048: 'user' is possibly 'undefined'.",
    "src/legacy.ts(2,10): error TS1005: ';' expected.",
    '',
    'Found 5 errors in 4 files.',
    '',
    'Errors  Files',
    '     2  src/api.ts:45',
    '     1  src/load.ts:3',
  ].join('\n');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['typescript', 'TypeScript error TS2322', {file:'src/api.ts', line:45, column:7}, 2],
    ['typescript', 'TypeScript error TS2307', {file:'src/load.ts', line:3, column:22}, 1],
    ['typescript', 'TypeScript error TS18048', {file:'src/user.ts', line:9, column:15}, 1],
    ['typescript', 'TypeScript error TS1005', {file:'src/legacy.ts', line:2, column:10}, 1],
  ]);
  const generic = rules.find(r => r.id === 'typescript').steps;
  assert.match(report.findings[0].steps[0], /declared type/);
  assert.match(report.findings[1].steps[0], /@types/);
  assert.match(report.findings[2].steps[0], /optional chaining/);
  assert.deepEqual(report.findings[3].steps, generic);
  for (const f of report.findings.slice(0, 3)) assert.deepEqual(f.steps.slice(1), generic);
  assert.doesNotMatch(JSON.stringify(report) + markdown(report), /Type 'string'|\.\/missing|'user'|';' expected/);
});

test('a TS2307 line is one TypeScript finding, while other unresolved modules stay js-module', () => {
  assert.deepEqual(analyze("src/a.ts(1,20): error TS2307: Cannot find module 'x'.").findings.map(f => f.id), ['typescript']);
  assert.deepEqual(analyze("Error: Cannot find module 'x'\n    at Module._resolveFilename (node:internal/modules/cjs/loader:1145:15)").findings.map(f => f.id), ['js-module']);
});

test('repeated tsc codes in one file become one finding with a count and sample locations', () => {
  const log = [
    "src/api.ts(45,7): error TS2322: Type 'string' is not assignable to type 'number'.",
    "src/api.ts(51,3): error TS2322: Type 'boolean' is not assignable to type 'number'.",
    "src/api.ts(52,3): error TS2322: Type 'null' is not assignable to type 'number'.",
    "src/api.ts(60,1): error TS2322: Type 'undefined' is not assignable to type 'number'.",
    "src/api.ts(45,7): error TS2322: Type 'string' is not assignable to type 'number'.",
    '',
    "src/api.ts:12:15 - error TS2345: Argument of type 'string' is not assignable to parameter of type 'number'.",
    "src/user.ts(9,15): error TS2322: Type 'string' is not assignable to type 'Id'.",
    '',
    'Found 7 errors in 2 files.',
    '',
    'Errors  Files',
    '     5  src/api.ts:45',
    '     1  src/user.ts:9',
  ].join('\n');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.title, f.location, f.occurrences]), [
    ['TypeScript error TS2322', {file: 'src/api.ts', line: 45, column: 7}, 5],
    ['TypeScript error TS2345', {file: 'src/api.ts', line: 12, column: 15}, 1],
    ['TypeScript error TS2322', {file: 'src/user.ts', line: 9, column: 15}, 1],
  ]);
  // The first location is the finding location; up to three distinct samples are kept.
  assert.deepEqual(report.findings[0].sampleLocations, [
    {file: 'src/api.ts', line: 45, column: 7},
    {file: 'src/api.ts', line: 51, column: 3},
    {file: 'src/api.ts', line: 52, column: 3},
  ]);
  assert.deepEqual(report.findings[1].sampleLocations, [{file: 'src/api.ts', line: 12, column: 15}]);
  assert.equal(report.findings[0].logLine, 1);
  // Sample paths follow the export rules of the finding location.
  const unsafe = analyze("src/[private]/api.ts(4,1): error TS2345: x\nsrc/[private]/api.ts(5,1): error TS2345: y");
  assert.deepEqual(unsafe.findings[0].sampleLocations.map(at => at.file), ['[path omitted]', '[path omitted]']);
  assert.doesNotMatch(JSON.stringify(report) + markdown(report), /is not assignable to type/);
});

test('JUnit XML groups findings into testcases with redacted failure details', () => {
  const line = 'src/api.ts(45,7): error TS2322: private-sentinel';
  const log = [line, line, 'src/api.ts:46:2 error TS2322: other', 'ENOSPC'].join('\n');
  const result = cli(['analyze', '-', '--format', 'junit', '--fail-on-findings'], log);
  assert.equal(result.status, 1);
  assert.equal(result.stderr, '');
  assert.doesNotMatch(result.stdout, /private-sentinel/);
  assert.ok(result.stdout.startsWith('<?xml version="1.0" encoding="UTF-8"?>\n'));
  assert.match(result.stdout, /<testsuites name="DevRescue" tests="2" failures="2">/);
  assert.match(result.stdout, /<testsuite name="DevRescue" tests="2" failures="2">/);
  assert.equal((result.stdout.match(/<testcase\b/g) || []).length, 2);
  assert.equal((result.stdout.match(/<failure\b/g) || []).length, 2);
  assert.match(result.stdout, /classname="build"[^>]*file="src\/api\.ts"/);
  assert.match(result.stdout, /3 occurrence\(s\)/);
  assert.match(result.stdout, /type="typescript"/);
  const diskCase = (result.stdout.match(/<testcase\b[\s\S]*?<\/testcase>/g) || []).find(block => block.includes('type="disk"'));
  assert.ok(diskCase);
  assert.doesNotMatch(diskCase, /\bfile="/);
  assert.equal(cli(['analyze', '-', '--format=junit'], log).stdout, result.stdout);
});

test('JUnit XML escapes special XML characters, strips control characters and omits unsafe paths', () => {
  const files = ['src\\api.ts', '../outside.ts', '/home/private.ts', 'src/[private].ts'];
  const log = files.map(file => file + ':5:1 error TS2322: x').join('\n');
  const result = cli(['analyze', '-', '--format', 'junit'], log);
  assert.equal(result.status, 0);
  assert.doesNotMatch(result.stdout, /private|outside/);
  const cases = result.stdout.match(/<testcase\b[^>]*>/g) || [];
  assert.equal(cases.length, 4);
  assert.match(cases[0], /file="src\/api\.ts"/);
  assert.ok(cases.slice(1).every(tag => !/\bfile="/.test(tag)));

  const xml = junit({
    findings: [{
      id: 'custom&<id>',
      category: 'cat&"1"',
      title: 'Title <a&b> "q" \'s\'\x00\x07\x1f',
      cause: 'Cause <tag> & "quote" \'apos\'\x0b\x0c',
      evidence: 'ev & <1>\x08',
      logLine: 3,
      occurrences: 2,
      steps: ['Step <1> & "2"'],
      location: {file: 'src/a&b.ts', line: 9},
    }],
  });
  assert.doesNotMatch(xml, /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/);
  assert.ok(xml.includes('&amp;&lt;id&gt;'));
  assert.ok(xml.includes('classname="cat&amp;&quot;1&quot;"'));
  assert.ok(xml.includes('Title &lt;a&amp;b&gt; &quot;q&quot; &apos;s&apos;'));
  assert.ok(xml.includes('Cause &lt;tag&gt; &amp; &quot;quote&quot; &apos;apos&apos;'));
  assert.ok(xml.includes('- Step &lt;1&gt; &amp; &quot;2&quot;'));
  assert.doesNotMatch(xml, /\bfile="/);
  const failureInner = xml.match(/<failure\b[^>]*>([\s\S]*?)<\/failure>/)?.[1];
  assert.ok(failureInner);
  assert.ok(!failureInner.includes('<'));
  assert.doesNotMatch(failureInner, /&(?!(?:amp|lt|gt|quot|apos);)/);
});

test('JUnit XML supports empty input, --top, --output, summaries and rejects conflicting formats', t => {
  const empty = cli(['analyze', '--format', 'junit', '--fail-on-findings'], '');
  assert.equal(empty.status, 0);
  assert.match(empty.stdout, /<testsuites name="DevRescue" tests="0" failures="0">/);
  assert.match(empty.stdout, /<testsuite name="DevRescue" tests="0" failures="0"\/>/);

  const top = cli(['analyze', '-', '--top', '1', '--format', 'junit'], 'EADDRINUSE\nENOSPC\n');
  assert.equal(top.status, 0);
  assert.match(top.stdout, /<testsuites name="DevRescue" tests="1" failures="1">/);
  assert.match(top.stdout, /<system-out>1 more grouped finding\(s\) hidden by --top\. Run without --top to see all\.<\/system-out>/);

  const dir = mkdtempSync(join(tmpdir(), 'devrescue-junit-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const out = join(dir, 'nested', 'junit.xml');
  const summary = join(dir, 'summary.md');
  writeFileSync(summary, '');
  const run = cli(['analyze', 'examples/build.log', '--format', 'junit', '--output', out], undefined, {GITHUB_STEP_SUMMARY: summary});
  assert.equal(run.status, 0);
  assert.equal(run.stdout, '');
  assert.equal(readFileSync(out, 'utf8'), cli(['analyze', 'examples/build.log', '--format', 'junit']).stdout);
  assert.match(readFileSync(summary, 'utf8'), /^# DevRescue report/);

  for (const flags of [
    ['--format=junit', '--format', 'junit'],
    ['--format', 'junit', '--markdown'],
    ['--json', '--format=junit'],
    ['--format', 'xml'],
  ]) {
    const invalid = cli(['analyze', '-', ...flags], 'ENOSPC');
    assert.equal(invalid.status, 2);
    assert.equal(invalid.stdout, '');
  }
});

test('Vite, esbuild and webpack errors are located once, with 1-based columns', () => {
  const log = readFileSync(resolve('test/fixtures/bundler-errors.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.location, f.occurrences]), [
    ['js-module', null, 1],
    ['esbuild-error', {file:'/home/runner/work/app/src/App.tsx', line:12, column:6}, 1],
    ['js-module', {file:'src/format.ts', line:1, column:24}, 1],
    ['esbuild-error', {file:'src/cart.ts', line:20, column:1}, 1],
    ['js-module', {file:'./src/index.js', line:3, column:1}, 1],
  ]);
  assert.deepEqual(report.findings.map(f => f.category), ['dependencies', 'build', 'dependencies', 'build', 'dependencies']);
  const output = cli(['analyze','-','--format','sarif'], log);
  assert.equal(output.status, 0, output.stderr);
  assert.deepEqual(JSON.parse(output.stdout).runs[0].results.map(r => r.locations?.[0].physicalLocation.artifactLocation.uri ?? null),
    [null, null, 'src/format.ts', 'src/cart.ts', 'src/index.js']);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report), /lodash-es|date-fns|\.\/missing|"count"|Unexpected "\}"/);
});

test('esbuild location lines may follow a blank line but not later text', () => {
  const header = '✘ [ERROR] Expected identifier but found "+"';
  assert.deepEqual(analyze([header, '    src/a.ts:2:4:'].join('\n')).findings[0].location, {file:'src/a.ts', line:2, column:5});
  assert.equal(analyze([header, 'note: unrelated', '    src/a.ts:2:4:'].join('\n')).findings[0].location, null);
  assert.deepEqual(analyze('X [ERROR] Could not resolve "x"\n\n    src/b.js:1:0:').findings.map(f => [f.id, f.location]),
    [['js-module', {file:'src/b.js', line:1, column:1}]]);
});

test('bundler warnings, successful builds and quoted messages report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/bundler-non-errors.txt'), 'utf8'));
});

test('Jest failures are reported per test at the first application frame, once', () => {
  const log = readFileSync(resolve('test/fixtures/jest-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['js-test-failure', 'Jest test failed', {file:'src/cart.test.js', line:12, column:24}, 1],
    ['js-test-failure', 'Jest test failed', {file:'src/cart.js', line:4, column:31}, 1],
    ['js-test-failure', 'Jest test file failed to run', null, 1],
    ['js-module', 'Module cannot be resolved', null, 1],
  ]);
  assert.equal(report.findings[0].category, 'tests');
  assert.match(report.findings[0].steps[0], /^npx jest <test file> -t "<test name>"$/);
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /adds items|negative quantities|Received: 4|reading 'qty'|missing-helper|debug total/);
});

test('Vitest failures are reported per test, and a file that failed to load once', () => {
  const log = readFileSync(resolve('test/fixtures/vitest-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['js-test-failure', 'Vitest test file failed to run', null, 1],
    ['js-test-failure', 'Vitest test failed', {file:'src/cart.test.ts', line:12, column:24}, 1],
    ['js-test-failure', 'Vitest test failed', {file:'src/cart.ts', line:4, column:31}, 1],
  ]);
  assert.match(report.findings[1].steps[0], /^npx vitest run <test file> -t "<test name>"$/);
  assert.doesNotMatch(JSON.stringify(report) + markdown(report), /adds items|negative quantities|expected 4 to be 3|missing-helper/);
});

test('a Jest FAIL line or summary without failure blocks keeps the generic test finding', () => {
  assert.deepEqual(analyze('FAIL src/cart.test.js\nTest Suites: 1 failed, 1 total\nTests:       1 failed, 1 total').findings
    .map(f => [f.id, f.occurrences]), [['test-failure', 2]]);
  assert.deepEqual(analyze('AssertionError: expected 4 to be 3').findings.map(f => f.id), ['test-failure']);
});

test('passing Jest and Vitest runs, console blocks and skipped tests report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/js-test-non-failures.txt'), 'utf8'));
});

test('Maven, javac and Kotlin errors are located once; dependency failures group', () => {
  const log = readFileSync(resolve('test/fixtures/jvm-failures.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.title, f.location, f.occurrences]), [
    ['jvm-compiler', 'Java compilation failed', {file:'/home/runner/work/shop/src/main/java/com/shop/Cart.java', line:12, column:25}, 1],
    ['jvm-compiler', 'Java compilation failed', {file:'[path omitted]', line:42, column:9}, 1],
    ['jvm-compiler', 'Kotlin compilation failed', {file:'/home/runner/work/shop/app/src/main/kotlin/com/shop/Order.kt', line:18, column:16}, 1],
    ['jvm-compiler', 'Kotlin compilation failed', {file:'/home/runner/work/shop/app/src/main/kotlin/com/shop/Legacy.kt', line:7, column:3}, 1],
    ['jvm-compiler', 'Java compilation failed', {file:'/home/runner/work/shop/core/src/main/java/com/shop/Stock.java', line:30}, 1],
    ['jvm-dependency', 'Java dependency could not be resolved', null, 3],
  ]);
  assert.deepEqual(report.findings.map(f => f.category), ['build', 'build', 'build', 'build', 'build', 'dependencies']);
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /totl|incompatible types|Expecting member|qty|missing-lib|other-lib|com\.shop:api/);
});

test('a Gradle or Maven failure summary is a lead only when nothing more specific matched', () => {
  assert.deepEqual(analyze('> Task :test FAILED\n\nFAILURE: Build failed with an exception.\n\n* What went wrong:\nExecution failed for task \':test\'.').findings
    .map(f => [f.id, f.title, f.location]), [['jvm-build-failed', 'Gradle build failed', null]]);
  assert.deepEqual(analyze('[INFO] BUILD FAILURE\n[INFO] Total time: 1 s').findings.map(f => f.title), ['Maven build failed']);
  assert.deepEqual(analyze('Main.java:3: error: x\nFAILURE: Build failed with an exception.').findings.map(f => f.id), ['jvm-compiler']);
});

test('Java and Kotlin warnings and successful builds report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/jvm-non-failures.txt'), 'utf8'));
});

test('Helm template errors are located and grouped; kubectl parse errors are located', () => {
  const log = readFileSync(resolve('test/fixtures/helm-kubernetes-errors.txt'), 'utf8');
  const report = analyze(log);
  assert.deepEqual(report.findings.map(f => [f.id, f.location, f.occurrences]), [
    ['helm-template', {file:'shop/templates/deployment.yaml', line:24, column:20}, 2],
    ['kubernetes-manifest', null, 3],
    ['helm-template', {file:'shop/templates/service.yaml', line:8, column:17}, 1],
    ['kubernetes-manifest', {file:'k8s/ingress.yaml', line:14}, 1],
  ]);
  assert.deepEqual(report.findings.map(f => f.category), ['infrastructure', 'infrastructure', 'infrastructure', 'infrastructure']);
  const output = cli(['analyze','-','--format','sarif','--fail-on-findings'], log);
  assert.equal(output.status, 1);
  assert.doesNotMatch(output.stdout + JSON.stringify(report) + markdown(report),
    /\.Values|repository|imagePullPolice|restartPolice|nil pointer|mapping values|did not find expected key/);
});

test('helm lint YAML line numbers count rendered output, so they are not used as a location', () => {
  assert.deepEqual(analyze('[ERROR] templates/configmap.yaml: unable to parse YAML: error converting YAML to JSON: yaml: line 9: did not find expected key')
    .findings.map(f => [f.id, f.location]), [['kubernetes-manifest', null]]);
});

test('successful Helm and kubectl runs, lint warnings and quoted messages report nothing', () => {
  const report = analyze(readFileSync(resolve('test/fixtures/helm-kubernetes-non-errors.txt'), 'utf8'));
  assert.equal(report.recognized, false);
  assert.deepEqual(report.findings, []);
});

test('bundler patterns stay linear on long lines', () => {
  const start = performance.now();
  analyze('a'.repeat(16000) + '.ts:1:1: ERROR');
  analyze('✘ [ERROR] ' + 'x'.repeat(16000) + '\n    ' + 'a'.repeat(16000) + ':1');
  analyze('ERROR in ' + 'a'.repeat(16000) + ' 1:');
});

test('Jest and Vitest patterns stay linear on long lines', () => {
  const start = performance.now();
  analyze(['  ● a', '    at ' + 'f ('.repeat(5000) + 'x.js:1:1)'].join('\n'));
  analyze(['  ● a', '    at ' + 'f ('.repeat(5000)].join('\n'));
  analyze(' FAIL  a' + ' > b'.repeat(4000));
  analyze([' FAIL  a > b', ' ❯ ' + 'x '.repeat(8000) + 'y.ts:1:1'].join('\n'));
});

test('JVM patterns stay linear on long lines', () => {
  const start = performance.now();
  analyze('[ERROR] ' + 'a'.repeat(16000) + '.java:[1');
  analyze('e: file://' + 'a'.repeat(16000) + '.kt: (1');
  analyze('   > Could not find ' + 'a:'.repeat(8000));
  analyze('a'.repeat(16000) + '.java:1: warn');
});

test('Helm and kubectl patterns stay linear on long lines', () => {
  const start = performance.now();
  analyze('Error: template: ' + 'a'.repeat(16000) + '.yaml:1:');
  analyze('Error from server (BadRequest): ' + 'x '.repeat(8000));
  analyze('error: error parsing ' + 'a'.repeat(16000));
  assert.ok(performance.now() - start < 2000);
});

test('diagnostics after the Jest summary still count each occurrence', () => {
  const log = readFileSync(new URL('./fixtures/jest-failures.txt', import.meta.url), 'utf8');
  const report = analyze(log + '\nENOSPC\nENOSPC');
  assert.equal(report.findings.find(finding => finding.id === 'disk').occurrences, 2);
});

test('distinct TypeScript codes on one line keep separate counts and hints', () => {
  const assignment = 'src/app.ts(1,8): error TS2322: mismatch';
  const property = 'src/app.ts(1,16): error TS2339: unknown property';
  const after = analyze([assignment, property, assignment].join('\n'));
  assert.deepEqual(after.findings.map(f => [f.title, f.occurrences]), [
    ['TypeScript error TS2322', 2],
    ['TypeScript error TS2339', 1],
  ]);
  assert.deepEqual(compare(analyze(assignment), after).added.map(f => f.title), ['TypeScript error TS2339']);
});

test('Docker build summaries distinguish missing inputs and storage exhaustion', () => {
  const cases = [
    ['ERROR: failed to solve: failed to compute cache key: failed to calculate checksum of ref demo: "/package.json": not found', /source.*missing/i, /build context|dockerignore/i],
    ['COPY failed: file not found in build context or excluded by .dockerignore: stat package.json: file does not exist', /source.*missing/i, /build context|dockerignore/i],
    ['ERROR: failed to solve: failed to copy files: write /tmp/demo: no space left on device', /storage/i, /disk|storage/i],
    ['#8 ERROR: failed to write layer: no space left on device', /storage/i, /disk|storage/i],
    ['failed to solve: rpc error: code = Unknown desc = failed to read dockerfile', /Docker build stage failed/i, /stage|Dockerfile/i],
    ["The command '/bin/sh -c make' returned a non-zero code: 2", /Docker build stage failed/i, /stage|Dockerfile/i],
  ];
  for (const [line, title, steps] of cases) {
    const report = analyze('Unrelated progress\n' + line);
    const finding = report.findings.find(f => f.id === 'docker-build');
    assert.ok(finding, line);
    assert.match(finding.title, title);
    assert.match(finding.steps.join(' '), steps);
    assert.equal(finding.logLine, 2);
    assert.equal(finding.automaticFix, false);
    assert.ok(!JSON.stringify(report).includes('/tmp/demo'));
  }
  const stage = analyze('ERROR [builder 2/4] COPY package.json .\nERROR: failed to solve: failed to calculate checksum of ref demo: "/package.json": not found');
  const findings = stage.findings.filter(f => f.id === 'docker-build');
  assert.equal(findings.length, 1);
  assert.equal(findings[0].occurrences, 2);
  assert.match(findings[0].title, /source.*missing/i);
  assert.equal(findings[0].logLine, 1);
});

test('Docker build diagnostics do not treat a non-Docker error or normal instruction as a failed build', () => {
  for (const line of [
    'solver: failed to solve the equation',
    '#7 [builder 2/4] RUN echo "failed to solve: demo"',
    '#8 [builder 3/4] COPY package.json .',
    'write /tmp/demo: no space left on device',
    'process exited with exit code 137',
    'COPY completed: file not found in optional manifest was ignored',
    'INFO: port is already allocated for the test fixture',
  ]) assert.ok(!analyze(line).findings.some(f => ['docker-build', 'docker-port'].includes(f.id)), line);
  const killed = analyze('ERROR: failed to solve: process "/bin/sh -c make" did not complete successfully: exit code: 137').findings.find(f => f.id === 'docker-build');
  assert.match(killed.title, /killed.*exit 137/i);
  assert.doesNotMatch(killed.title, /OOM/i);
  assert.match(killed.cause, /may|possible|commonly/i);
  const fixture = name => readFileSync(resolve('test/fixtures', name), 'utf8');
  assert.deepEqual(analyze(fixture('docker-non-failures.txt')).findings, []);
});

test('Docker build and Compose fixtures point at the failing line with a next step', () => {
  const fixture = name => readFileSync(resolve('test/fixtures', name), 'utf8');
  const copy = analyze(fixture('docker-copy-missing.log'));
  assert.deepEqual(copy.findings.map(f => [f.id, f.title, f.logLine, f.category]), [
    ['docker-build', 'Docker build source missing', 1, 'containers'],
  ]);
  assert.match(copy.findings[0].steps.join(' '), /build context|dockerignore/i);

  const oom = analyze(fixture('docker-oom.log'));
  assert.deepEqual(oom.findings.map(f => [f.id, f.logLine]), [['memory', 2], ['docker-build', 2]]);
  const buildOom = oom.findings.find(f => f.id === 'docker-build');
  assert.match(buildOom.title, /killed.*exit 137/i);
  assert.match(buildOom.cause, /memory|SIGKILL/i);
  assert.match(buildOom.steps.join(' '), /memory limits.*parallel/i);

  const port = analyze(fixture('docker-compose-port.log'));
  assert.deepEqual(port.findings.map(f => [f.id, f.title, f.logLine, f.category]), [
    ['docker-port', 'Docker port 8080 is already allocated', 5, 'containers'],
  ]);
  assert.equal(port.findings[0].location, null);
  assert.match(port.findings[0].steps.join(' '), /docker ps/);
  assert.match(port.findings[0].steps.join(' '), /port mapping/i);
  assert.ok(!markdown(port).includes('demo-web-1'));
  assert.ok(!markdown(port).includes('0.0.0.0:8080'));
  assert.ok(!JSON.stringify(port).includes('0.0.0.0:8080'));
  assert.equal(sarif(port).runs[0].results[0].locations, undefined);
});

test('Docker port allocation diagnostics also recognize bare and Compose errors', () => {
  for (const line of [
    'ERROR: for web Cannot start service web: driver failed programming external connectivity on endpoint web: Bind for 0.0.0.0:80 failed: port is already allocated',
    'Error: port is already allocated',
    'port is already allocated',
  ]) assert.deepEqual(analyze(line).findings.map(f => f.id), ['docker-port'], line);
  for (const line of [
    'INFO: port is already allocated for the test fixture',
    '#7 [builder 2/4] RUN echo "port is already allocated"',
  ]) assert.equal(analyze(line).recognized, false, line);
  const repeated = analyze('Bind for 0.0.0.0:8080 failed: port is already allocated\nBind for 0.0.0.0:8080 failed: port is already allocated');
  assert.equal(repeated.findings.length, 1);
  assert.equal(repeated.findings[0].occurrences, 2);

  const ports = analyze([
    'Error response from daemon: driver failed programming external connectivity on endpoint demo-web-1: Bind for 0.0.0.0:8080 failed: port is already allocated',
    'Error response from daemon: driver failed programming external connectivity on endpoint demo-api-1: Bind for 0.0.0.0:9090 failed: port is already allocated',
  ].join('\n'));
  assert.deepEqual(ports.findings.map(f => [f.id, f.title, f.logLine, f.location, f.occurrences]), [
    ['docker-port', 'Docker port 8080 is already allocated', 1, null, 1],
    ['docker-port', 'Docker port 9090 is already allocated', 2, null, 1],
  ]);
  assert.ok(!JSON.stringify(ports).includes('0.0.0.0:8080'));
  assert.equal(compare(analyze('Bind for 0.0.0.0:8080 failed: port is already allocated'),
    analyze('Bind for 0.0.0.0:9090 failed: port is already allocated')).added.length, 1);
});

test('network and TLS error signatures match with hints and avoid false positives', () => {
  const expected = ['net-connect', 'net-timeout', 'dns', 'tls', 'tls'];
  const lines = readFileSync(new URL('./fixtures/network-tls-errors.txt', import.meta.url), 'utf8').trim().split(/\r?\n/);
  assert.equal(lines.length, expected.length);
  lines.forEach((line, idx) => {
    const report = analyze(line);
    assert.deepEqual(report.findings.map(f => f.id), [expected[idx]], line);
    assert.equal(report.findings[0].category, 'network', line);
    assert.ok(report.findings[0].cause.length > 0, line);
    assert.ok(report.findings[0].steps.length > 0, line);
  });
  assert.deepEqual(analyze('Error: connect ECONNREFUSED 127.0.0.1:5432').findings.map(f => f.id), ['db-connect']);
  const nonErrors = readFileSync(new URL('./fixtures/network-tls-non-errors.txt', import.meta.url), 'utf8').trim().split(/\r?\n/);
  for (const line of nonErrors) {
    assert.equal(analyze(line).recognized, false, line);
  }
});

test('database ports must match exactly before suppressing generic connection errors', () => {
  for (const port of [5432, 3306, 15432, 33060]) {
    assert.deepEqual(analyze('connect ECONNREFUSED 127.0.0.1:' + port).findings.map(f => f.id),
      [port === 5432 || port === 3306 ? 'db-connect' : 'net-connect']);
  }
});
